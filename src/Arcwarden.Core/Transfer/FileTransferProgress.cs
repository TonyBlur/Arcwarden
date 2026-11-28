using System.Buffers;
using System.Net;

namespace Arcwarden.Core;

public enum FileTransferStage
{
    Encrypting,
    PreparingUpload,
    Uploading,
    AwaitingServer,
    Downloading,
    Verifying,
    Decrypting,
}

public readonly record struct FileTransferProgress(FileTransferStage Stage, long BytesProcessed = 0, long? TotalBytes = null);

internal static class FileTransferStreams
{
    internal static async Task CopyAsync(Stream source, Stream destination, FileTransferStage stage,
        long? length, long limit, IProgress<FileTransferProgress>? progress, CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        progress?.Report(new(stage, 0, length));
        const int bufferSize = 65536;
        var buffer = ArrayPool<byte>.Shared.Rent(bufferSize);
        try
        {
            long copied = 0;
            int count;
            while ((count = await source.ReadAsync(buffer.AsMemory(0, bufferSize), cancellation).ConfigureAwait(false)) > 0)
            {
                copied += count;
                if (copied > limit || copied > length) throw new VaultInputException();
                await destination.WriteAsync(buffer.AsMemory(0, count), cancellation).ConfigureAwait(false);
                progress?.Report(new(stage, copied, length));
            }
            cancellation.ThrowIfCancellationRequested();
            if (length is { } expected && copied != expected)
                throw new IOException("The transfer ended before the expected number of bytes.");
        }
        finally { ArrayPool<byte>.Shared.Return(buffer, clearArray: true); }
    }
}

internal sealed class EncryptedUploadContent(Stream source, IProgress<FileTransferProgress>? progress,
    CancellationToken transferCancellation) : HttpContent
{
    private readonly long _length = source.Length;

    protected override bool TryComputeLength(out long length)
    {
        length = _length;
        return true;
    }

    protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) =>
        WriteAsync(stream, transferCancellation);

    protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context, CancellationToken cancellationToken) =>
        WriteAsync(stream, cancellationToken);

    private async Task WriteAsync(Stream stream, CancellationToken cancellation)
    {
        // The request never owns the encrypted file. Rewind for a retried body.
        source.Position = 0;
        await FileTransferStreams.CopyAsync(source, stream, FileTransferStage.Uploading, _length, _length, progress, cancellation)
            .ConfigureAwait(false);
        progress?.Report(new(FileTransferStage.AwaitingServer));
    }
}
