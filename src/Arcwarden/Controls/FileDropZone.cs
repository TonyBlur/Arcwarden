using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Windows.ApplicationModel.DataTransfer;
using Windows.Storage;

namespace Arcwarden;

internal static class FileDropZone
{
    private sealed class State
    {
        public Func<bool> CanDrop = static () => false;
        public Func<string> Caption = static () => "";
        public Action<string[]> OnDrop = static _ => { };
        public Brush? OriginalBorder;
        public Thickness OriginalThickness;
        public bool Highlighted;
    }

    private static readonly ConditionalWeakTable<UIElement, State> Attached = new();

    public static void Attach(UIElement element, Func<bool> canDrop, Func<string> caption, Action<string[]> onDrop)
    {
        var state = Attached.GetValue(element, static target =>
        {
            var created = new State();
            target.AllowDrop = true;
            target.DragOver += OnDragOver;
            target.DragLeave += OnDragLeave;
            target.Drop += OnDrop;
            return created;
        });
        state.CanDrop = canDrop;
        state.Caption = caption;
        state.OnDrop = onDrop;
    }

    private static void OnDragOver(object sender, DragEventArgs e)
    {
        if (sender is not UIElement element || !Attached.TryGetValue(element, out var state)) return;
        if (!state.CanDrop() || !e.DataView.Contains(StandardDataFormats.StorageItems))
        {
            e.AcceptedOperation = DataPackageOperation.None;
            SetHighlight(element, state, active: false);
            return;
        }
        e.AcceptedOperation = DataPackageOperation.Copy;
        e.DragUIOverride.Caption = state.Caption();
        e.DragUIOverride.IsCaptionVisible = true;
        e.DragUIOverride.IsGlyphVisible = true;
        e.DragUIOverride.IsContentVisible = false;
        e.Handled = true;
        SetHighlight(element, state, active: true);
    }

    private static void OnDragLeave(object sender, DragEventArgs e)
    {
        if (sender is UIElement element && Attached.TryGetValue(element, out var state))
            SetHighlight(element, state, active: false);
    }

    private static void OnDrop(object sender, DragEventArgs e)
    {
        if (sender is not UIElement element || !Attached.TryGetValue(element, out var state)) return;
        SetHighlight(element, state, active: false);
        if (!state.CanDrop() || !e.DataView.Contains(StandardDataFormats.StorageItems)) return;

        e.Handled = true;
        var deferral = e.GetDeferral();
        CrashGuard.Run("FileDropZone.Drop", async () =>
        {
            try
            {
                var items = await e.DataView.GetStorageItemsAsync();
                var paths = items.OfType<StorageFile>()
                    .Select(file => file.Path)
                    .Where(path => !string.IsNullOrWhiteSpace(path))
                    .ToArray();
                if (paths.Length > 0 && state.CanDrop())
                    state.OnDrop(paths);
            }
            catch (Exception error) when (error is COMException or UnauthorizedAccessException or IOException) { }
            finally
            {
                deferral.Complete();
            }
        });
    }

    private static void SetHighlight(UIElement element, State state, bool active)
    {
        if (element is not Border border || state.Highlighted == active) return;
        if (active)
        {
            state.OriginalBorder = border.BorderBrush;
            state.OriginalThickness = border.BorderThickness;
            if (Application.Current.Resources.TryGetValue("AccentFillColorDefaultBrush", out var brush) && brush is Brush accent)
                border.BorderBrush = accent;
            border.BorderThickness = new Thickness(2);
            state.Highlighted = true;
        }
        else
        {
            border.BorderBrush = state.OriginalBorder;
            border.BorderThickness = state.OriginalThickness;
            state.Highlighted = false;
        }
    }
}
