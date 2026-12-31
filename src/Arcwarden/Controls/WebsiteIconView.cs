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

        var cached = WebsiteIconCache.Get(uri);
        var loaded = cached is { PixelWidth: > 0, PixelHeight: > 0 };
        Border? fallback = null;
        if (!loaded)
        {
            var glyph = WindowsIcons.Create(AppIcons.Globe);
            glyph.HorizontalAlignment = HorizontalAlignment.Center;
            fallback = new Border { Child = glyph, CornerRadius = new CornerRadius(UiStyle.Radius), Style = FallbackStyle.Value };
            Children.Add(fallback);
        }

        var image = new Image
        {
            Width = imageSize, Height = imageSize,
            HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center,
            Source = cached,
        };
        Children.Add(image);

        void UpdateFallback()
        {
            if (fallback is null) return;
            fallback.Visibility = image.Source is BitmapImage { PixelWidth: > 0, PixelHeight: > 0 }
                ? Visibility.Collapsed : Visibility.Visible;
        }

        image.ImageOpened += (_, _) => UpdateFallback();
        image.ImageFailed += (_, _) => UpdateFallback();
        Loaded += (_, _) =>
        {
            if (image.Source is null)
            {
                image.Source = WebsiteIconCache.Get(uri);
                UpdateFallback();
            }
        };
        Unloaded += (_, _) => image.Source = null;
    }
}

internal sealed class WebsiteIconCache
{
    private const int Capacity = 64;
    // The detail pane is the largest consumer. Smaller views scale this same decoded image.
    private const int SharedDecodeWidth = 36;
    private const double FailureRetryMilliseconds = 30_000;

    // BitmapImage belongs to the UI thread that created it.
    [ThreadStatic]
    private static WebsiteIconCache? _current;
    private readonly Dictionary<string, LinkedListNode<Entry>> _entries = new(StringComparer.Ordinal);
    private readonly LinkedList<Entry> _recency = [];

    private sealed class Entry(string uri, BitmapImage bitmap)
    {
        public string Uri { get; } = uri;
        public BitmapImage Bitmap { get; } = bitmap;
        public long? FailedAt { get; set; }
    }

    internal static BitmapImage Get(string uri) => (_current ??= new()).Find(uri);

    internal static void Clear() => _current = null;

    private BitmapImage Find(string uri)
    {
        if (_entries.TryGetValue(uri, out var existing))
        {
            _recency.Remove(existing);
            if (existing.Value.FailedAt is not { } failedAt || Environment.TickCount64 - failedAt < FailureRetryMilliseconds)
            {
                _recency.AddFirst(existing);
                return existing.Value.Bitmap;
            }
            _entries.Remove(uri);
        }

        var bitmap = new BitmapImage { DecodePixelType = DecodePixelType.Logical, DecodePixelWidth = SharedDecodeWidth };
        var entry = new Entry(uri, bitmap);
        bitmap.ImageFailed += (_, _) => entry.FailedAt = Environment.TickCount64;
        if (Uri.TryCreate(uri, UriKind.Absolute, out var parsed))
            bitmap.UriSource = parsed;
        else
            entry.FailedAt = Environment.TickCount64;
        _entries.Add(uri, _recency.AddFirst(entry));
        if (_entries.Count > Capacity && _recency.Last is { } oldest)
        {
            _entries.Remove(oldest.Value.Uri);
            _recency.RemoveLast();
        }
        return bitmap;
    }
}
