using System.Security.Cryptography;

namespace Bytewarden.Core;

internal static class SendFile
{
    private const long MaxBytes = 500L * 1024 * 1024;
    private const long FreeSpaceReserve = 512L * 1024 * 1024;
    private const int BufferSize = 65536;
    private const int HeaderSize = 49;

    public static async Task<FileStream> EncryptAsync(string filePath, byte[] key, CancellationToken cancellation)
    {
        await using var source = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read,
            BufferSize, FileOptions.Asynchronous | FileOptions.SequentialScan);
        if (source.Length is <= 0 or > MaxBytes) throw new SendInputException();
        var folder = Path.GetTempPath();
        if (Path.GetPathRoot(folder) is { } drive && !drive.StartsWith(@"\\", StringComparison.Ordinal) &&
            new DriveInfo(drive).AvailableFreeSpace < source.Length + FreeSpaceReserve)
            throw new IOException("Not enough temporary storage.");

        var output = new FileStream(Path.Combine(folder, Path.GetRandomFileName()), FileMode.CreateNew,
            FileAccess.ReadWrite, FileShare.None, BufferSize, FileOptions.Asynchronous | FileOptions.DeleteOnClose);
        var buffer = new byte[BufferSize];
        try
        {
            using var aes = Aes.Create();
            aes.SetKey(key.AsSpan(0, 32));
            aes.GenerateIV();
            using var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, key.AsSpan(32));
            var header = new byte[HeaderSize];
            header[0] = 2;
            aes.IV.CopyTo(header, 1);
            await output.WriteAsync(header, cancellation).ConfigureAwait(false);

            await using (var crypto = new CryptoStream(output, aes.CreateEncryptor(), CryptoStreamMode.Write, leaveOpen: true))
            {
                int length;
                while ((length = await source.ReadAsync(buffer, cancellation).ConfigureAwait(false)) > 0)
                    await crypto.WriteAsync(buffer.AsMemory(0, length), cancellation).ConfigureAwait(false);
                await crypto.FlushFinalBlockAsync(cancellation).ConfigureAwait(false);
            }

            output.Position = HeaderSize;
            hmac.AppendData(header.AsSpan(1, 16));
            int read;
            while ((read = await output.ReadAsync(buffer, cancellation).ConfigureAwait(false)) > 0)
                hmac.AppendData(buffer.AsSpan(0, read));
            output.Position = 17;
            await output.WriteAsync(hmac.GetHashAndReset(), cancellation).ConfigureAwait(false);
            output.Position = 0;
            return output;
        }
        catch
        {
            await output.DisposeAsync().ConfigureAwait(false);
            throw;
        }
        finally { CryptographicOperations.ZeroMemory(buffer); }
    }
}

internal sealed class NonOwningSendStream(Stream source) : Stream
{
    public override bool CanRead => source.CanRead;
    public override bool CanSeek => source.CanSeek;
    public override bool CanWrite => false;
    public override long Length => source.Length;
    public override long Position { get => source.Position; set => source.Position = value; }
    public override long Seek(long offset, SeekOrigin origin) => source.Seek(offset, origin);
    public override int Read(byte[] buffer, int offset, int count) => source.Read(buffer, offset, count);
    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
        source.ReadAsync(buffer, cancellationToken);
    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        source.ReadAsync(buffer, offset, count, cancellationToken);
    public override void Flush() => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}
