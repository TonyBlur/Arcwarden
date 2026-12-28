using System.Security.Cryptography;
using Arcwarden.Core;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Reactor.Hosting;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using static Arcwarden.UiStyle;
using static Microsoft.UI.Reactor.Factories;

namespace Arcwarden;

internal sealed partial class VaultWindow
{
    private static Element ZoomViewport(Element content, double zoom)
    {
        void Layout(Canvas viewport, double width, double height)
        {
            if (viewport.Children.FirstOrDefault() is not FrameworkElement child || width <= 0 || height <= 0) return;
            var safeZoom = zoom is > 0.5 and <= 2.0 ? zoom : 1.0;
            var logicalWidth = width / safeZoom;
            var logicalHeight = height / safeZoom;
            if (double.IsNaN(child.Width) || Math.Abs(child.Width - logicalWidth) > 0.25) child.Width = logicalWidth;
            if (double.IsNaN(child.Height) || Math.Abs(child.Height - logicalHeight) > 0.25) child.Height = logicalHeight;
            if (Math.Abs(safeZoom - 1.0) > 0.001)
            {
                if (child.RenderTransform is not ScaleTransform scale) child.RenderTransform = scale = new ScaleTransform();
                scale.ScaleX = scale.ScaleY = safeZoom;
            }
            else if (child.RenderTransform is ScaleTransform existing)
            {
                existing.ScaleX = existing.ScaleY = 1.0;
            }
            if (viewport.Clip is not RectangleGeometry clip) viewport.Clip = clip = new RectangleGeometry();
            clip.Rect = new Windows.Foundation.Rect(0, 0, width, height);
        }

        return new CanvasElement([content])
            .Set(control => Layout(control, control.ActualWidth, control.ActualHeight))
            .OnSizeChanged((control, args) => Layout((Canvas)control, args.NewSize.Width, args.NewSize.Height));
    }

    private sealed record CloneConfirmation(Guid Key, VaultClonePreview Source, VaultItemAccess Access);

    private static VaultEditDraft? BuildCloneDraft(UiText t, VaultSession session, VaultClonePreview preview)
    {
        if (session.ReadCloneDraft(preview) is not { } clone) return null;
        var fields = new Dictionary<string, string>(clone.Fields, StringComparer.Ordinal)
        {
            ["name"] = t.Format("Vault.CloneName", clone.Fields.GetValueOrDefault("name") ?? ""),
        };
        return clone with { Fields = fields };
    }

    private static Element BuildItemEditor(
        UiText t, VaultEditDraft draft, VaultItems vault, VaultSession session, AccountProfile account,
        bool busy, Func<Func<Task>, CancellationToken, Task> runEditorSave, Action cancel,
        GeneratorProps generator, Action? addAttachment, Action sync,
        Action<string, InfoBarSeverity> notify, Action committed, Action<VaultEditDraft>? popOut, string key) =>
        new ComponentElement(typeof(VaultEditor), new EditorProps(
            t, draft, vault.Folders, busy, runEditorSave, cancel, generator, addAttachment,
            session.HasMasterPassword,
            session.AccountSecurityVersion == 0 ? vault : vault with { Organizations = [], Collections = [] },
            session.AllowsPersonalOwnership, session.IsOffline, sync, session, notify,
            committed, account.DefaultUriMatch, popOut))
            .WithKey(key);

    private static Element BuildItemDetails(
        UiText t, VaultItem item, VaultItems vault, VaultSession session, AccountProfile account,
        bool busy, Action<string> copy, Action<string, InfoBarSeverity> notify,
        Action? close, Action edit, Action cloneItem, Action delete, Action history,
        Action authorize, Action? share, Action<VaultMutation> mutate, ElementTheme theme,
        Action? popOut, string key) =>
        new ComponentElement(typeof(VaultItemDetailsPane), new VaultItemDetailsProps(
            t, item, vault, session, account, busy, copy, notify,
            close, edit, cloneItem, delete, history, authorize, share, mutate, theme, popOut))
            .WithKey(key);

    private static Element ConfirmDeletionDialog(UiText t, VaultItem[] items, ElementTheme theme,
        Action dismiss, Action<VaultMutation> confirm, string key = "item-delete")
    {
        var permanent = items[0].IsDeleted;
        var label = DeleteLabel(t, permanent);
        var message = permanent
            ? items.Length == 1
                ? t.Format("Vault.ConfirmPermanentDeleteItem", items[0].Name)
                : t.Format("Vault.ConfirmPermanentDeleteItems", items.Length)
            : items.Length == 1
                ? t.Format("Vault.ConfirmTrashItem", items[0].Name)
                : t.Format("Vault.ConfirmTrashItems", items.Length);
        return (ContentDialog(label, Description(message), label).Closed(result =>
        {
            dismiss();
            if (result == ContentDialogResult.Primary)
                confirm(permanent ? VaultMutation.PermanentDelete : VaultMutation.Trash);
        }) with
        {
            IsOpen = true,
            CloseButtonText = t.Get("Common.Cancel"),
            DefaultButton = ContentDialogButton.Close,
        }).Set((ContentDialog dialog) =>
        {
            dialog.RequestedTheme = theme;
            dialog.PrimaryButtonStyle = CriticalActionStyle.Value;
        }).WithKey(key);
    }

    private static Element ConfirmArchiveDialog(UiText t, VaultItem[] items, ElementTheme theme,
        Action dismiss, Action confirm, string key = "item-archive")
    {
        var label = t.Get("Settings.Archive");
        var prompt = items.Length == 1
            ? t.Format("Vault.ConfirmArchiveItem", items[0].Name)
            : t.Format("Vault.ConfirmArchiveItems", items.Length);
        var content = VStack(8, Description(prompt), items.Any(item => item.OrganizationId is not null)
            ? Description(t.Get("Vault.SharedArchiveScope")) : null);
        return (ContentDialog(label, content, label).Closed(result =>
        {
            dismiss();
            if (result == ContentDialogResult.Primary) confirm();
        }) with
        {
            IsOpen = true,
            CloseButtonText = t.Get("Common.Cancel"),
            DefaultButton = ContentDialogButton.Close,
        }).Set((ContentDialog dialog) => dialog.RequestedTheme = theme).WithKey(key);
    }

    private static Element ConfirmClonePasskeysDialog(UiText t, Guid key, ElementTheme theme, Action<bool> settled) =>
        (ContentDialog(t.Get("Vault.ClonePasskeysTitle"),
            Description(t.Get("Vault.ClonePasskeysPrompt")).TextWrapping(), t.Get("Common.Continue"))
            .Closed(result => settled(result == ContentDialogResult.Primary)) with
        {
            IsOpen = true,
            CloseButtonText = t.Get("Common.Cancel"),
            DefaultButton = ContentDialogButton.Close,
        }).Set((ContentDialog dialog) => dialog.RequestedTheme = theme)
            .WithKey($"clone-passkeys:{key:N}");

    private static Element PasswordHistoryDialog(UiText t, IReadOnlyList<VaultPasswordHistoryEntry> entries,
        ElementTheme theme, Action<string> copy, Action<string, InfoBarSeverity> notify, Action close, string key = "item-history") =>
        DialogChrome.Create(t, t.Get("Vault.PasswordHistory"),
            FadeScrollList(VStack(12, entries.Select((entry, index) =>
                new ComponentElement(typeof(DetailSecretField), new DetailSecretProps(t,
                    entry.LastUsed?.ToLocalTime().ToString("g") ?? "—", () => entry.Password, copy, notify))
                    .WithKey(index.ToString())).ToArray()), maxHeight: 360), theme)
            .Closed(_ => close()).WithKey(key);

    private static Action AttachWindowSizeMemory(ReactorWindow window, int minW, int minH,
        int initialW, int initialH, Func<Action<int, int>?> getSaver)
    {
        var lastSavedW = initialW;
        var lastSavedH = initialH;
        int? pendingW = null;
        int? pendingH = null;
        var timer = window.NativeWindow.DispatcherQueue.CreateTimer();
        timer.Interval = TimeSpan.FromMilliseconds(350);
        timer.IsRepeating = false;

        void Flush()
        {
            timer.Stop();
            if (pendingW is not { } w || pendingH is not { } h) return;
            pendingW = null;
            pendingH = null;
            if (w == lastSavedW && h == lastSavedH) return;
            lastSavedW = w;
            lastSavedH = h;
            getSaver()?.Invoke(w, h);
        }

        void OnTick(Microsoft.UI.Dispatching.DispatcherQueueTimer sender, object args) => Flush();

        void OnChanged(AppWindow sender, AppWindowChangedEventArgs args)
        {
            if (!args.DidSizeChange) return;
            try
            {
                if (!sender.IsVisible) return;
                if (sender.Presenter is OverlappedPresenter { State: OverlappedPresenterState.Minimized or OverlappedPresenterState.Maximized })
                    return;
                var scale = window.NativeWindow.Content?.XamlRoot?.RasterizationScale is > 0 and var s ? s : 1.0;
                var w = Math.Clamp((int)Math.Round(sender.Size.Width / scale), minW, 3840);
                var h = Math.Clamp((int)Math.Round(sender.Size.Height / scale), minH, 2160);
                if (w == lastSavedW && h == lastSavedH)
                {
                    pendingW = null;
                    pendingH = null;
                    timer.Stop();
                    return;
                }
                pendingW = w;
                pendingH = h;
                timer.Start();
            }
            catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException
                or System.Runtime.InteropServices.COMException) { }
        }

        void OnClosed(object? sender, EventArgs args) => Flush();

        timer.Tick += OnTick;
        window.AppWindow.Changed += OnChanged;
        window.Closed += OnClosed;
        return () =>
        {
            Flush();
            timer.Tick -= OnTick;
            try { window.AppWindow.Changed -= OnChanged; }
            catch (Exception error) when (error is InvalidOperationException or ObjectDisposedException
                or System.Runtime.InteropServices.COMException) { }
            window.Closed -= OnClosed;
        };
    }
}
