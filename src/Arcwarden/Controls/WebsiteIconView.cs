using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Markup;
using Microsoft.UI.Xaml.Media.Imaging;

namespace Arcwarden;

internal sealed partial class WebsiteIconView : Grid
{
    private static readonly Lazy<Style> FallbackStyle = new(() => (Style)XamlReader.Load("""
        <Style xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" TargetType="Border">
            <Setter Property="Background" Value="{ThemeResource ControlFillColorSecondaryBrush}" />
        </Style>
        """));

    internal WebsiteIconView(string uri, double size)
    {
        var imageSize = (int)(size - 8);
        Width = Height = size;
        IsHitTestVisible = false;

        var glyph = WindowsIcons.Create("\uE774");
        glyph.HorizontalAlignment = HorizontalAlignment.Center;
        var fallback = new Border { Child = glyph, CornerRadius = new CornerRadius(UiStyle.Radius), Style = FallbackStyle.Value };
        var image = new Image
        {
            Width = imageSize, Height = imageSize,
            HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center,
        };
        Children.Add(fallback);
        Children.Add(image);
        image.ImageOpened += (_, _) => UpdateFallback();
        image.ImageFailed += (_, _) => UpdateFallback();
        image.Source = WebsiteIconCache.Get(uri, imageSize);
        UpdateFallback();

        void UpdateFallback() => fallback.Visibility = image.Source is BitmapImage { PixelWidth: > 0, PixelHeight: > 0 }
            ? Visibility.Collapsed : Visibility.Visible;
    }
}

internal sealed class WebsiteIconCache
{
    private const int Capacity = 128;
    private const double FailureRetryMilliseconds = 30_000;

    // BitmapImage belongs to the UI thread that created it.
    [ThreadStatic]
    private static WebsiteIconCache? _current;
    private readonly Dictionary<(string Uri, int Width), LinkedListNode<Entry>> _entries = [];
    private readonly LinkedList<Entry> _recency = [];

    private sealed class Entry((string Uri, int Width) key, BitmapImage bitmap)
    {
        public (string Uri, int Width) Key { get; } = key;
        public BitmapImage Bitmap { get; } = bitmap;
        public long? FailedAt { get; set; }
    }

    internal static BitmapImage Get(string uri, int width) => (_current ??= new()).Find((uri, width));

    internal static void Clear() => _current = null;

    private BitmapImage Find((string Uri, int Width) key)
    {
        if (_entries.TryGetValue(key, out var existing))
        {
            _recency.Remove(existing);
            if (existing.Value.FailedAt is not { } failedAt || Environment.TickCount64 - failedAt < FailureRetryMilliseconds)
            {
                _recency.AddFirst(existing);
                return existing.Value.Bitmap;
            }
            _entries.Remove(key);
        }

        var bitmap = new BitmapImage { DecodePixelType = DecodePixelType.Logical, DecodePixelWidth = key.Width };
        var entry = new Entry(key, bitmap);
        bitmap.ImageFailed += (_, _) => entry.FailedAt = Environment.TickCount64;
        bitmap.UriSource = new Uri(key.Uri);
        _entries.Add(key, _recency.AddFirst(entry));
        if (_entries.Count > Capacity && _recency.Last is { } oldest)
        {
            _entries.Remove(oldest.Value.Key);
            _recency.RemoveLast();
        }
        return bitmap;
    }
}
