using Microsoft.UI;
using Microsoft.UI.Xaml.Media.Imaging;
using Microsoft.Windows.Storage.Pickers;
using Windows.Graphics.Imaging;
using Windows.Storage;
using Windows.Storage.Streams;

namespace Bytewarden;

internal static class AccountAvatar
{
    private static readonly string DirectoryPath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Bytewarden", "avatars");

    public static async Task<Guid?> PickAsync(WindowId window)
    {
        var picker = new FileOpenPicker(window);
        picker.FileTypeFilter.Add(".png");
        picker.FileTypeFilter.Add(".jpg");
        picker.FileTypeFilter.Add(".jpeg");
        var choice = await picker.PickSingleFileAsync();
        if (choice is null) return null;

        var file = await StorageFile.GetFileFromPathAsync(choice.Path);
        using var source = await file.OpenReadAsync();
        if (source.Size > 16 * 1024 * 1024) throw new InvalidDataException();
        var decoder = await BitmapDecoder.CreateAsync(source);
        var longestSide = Math.Max(decoder.PixelWidth, decoder.PixelHeight);
        if (longestSide is 0 or > 8192) throw new InvalidDataException();

        var scale = Math.Min(1.0, 160.0 / longestSide);
        using var pixels = await decoder.GetSoftwareBitmapAsync(BitmapPixelFormat.Bgra8, BitmapAlphaMode.Premultiplied,
            new BitmapTransform
            {
                ScaledWidth = Math.Max(1, (uint)Math.Round(decoder.PixelWidth * scale)),
                ScaledHeight = Math.Max(1, (uint)Math.Round(decoder.PixelHeight * scale)),
                InterpolationMode = BitmapInterpolationMode.Fant,
            }, ExifOrientationMode.RespectExifOrientation, ColorManagementMode.ColorManageToSRgb);

        using var encoded = new InMemoryRandomAccessStream();
        var encoder = await BitmapEncoder.CreateAsync(BitmapEncoder.PngEncoderId, encoded);
        encoder.SetSoftwareBitmap(pixels);
        await encoder.FlushAsync();

        var id = Guid.NewGuid();
        Directory.CreateDirectory(DirectoryPath);
        using var data = encoded.GetInputStreamAt(0).AsStreamForRead();
        await using var output = File.Create(AvatarPath(id));
        await data.CopyToAsync(output);
        return id;
    }

    public static BitmapImage? Open(Guid? id) =>
        id is { } key && File.Exists(AvatarPath(key)) ? new BitmapImage(new Uri(AvatarPath(key))) : null;

    public static void Remove(Guid? id)
    {
        if (id is not { } key) return;
        try { File.Delete(AvatarPath(key)); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException) { }
    }

    private static string AvatarPath(Guid id) => Path.Combine(DirectoryPath, $"{id:N}.png");
}
