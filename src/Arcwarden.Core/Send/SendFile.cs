using System.Security.Cryptography;

namespace Arcwarden.Core;

internal static class SendFile
{
    internal const long MaxBytes = 500L * 1024 * 1024;
    private const long FreeSpaceReserve = 512L * 1024 * 1024;
    private const int BufferSize = 65536;
    private const int HeaderSize = 49;

    public static async Task<FileStream> EncryptAsync(string filePath, byte[] key, CancellationToken cancellation,
        IProgress<FileTransferProgress>? progress = null)
    {
        await using var source = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read,
            BufferSize, FileOptions.Asynchronous | FileOptions.SequentialScan);
        var length = source.Length;
        if (length is <= 0 or > MaxBytes) throw new SendInputException();
        return await EncryptTemporaryAsync(length, key, output =>
            FileTransferStreams.CopyAsync(source, output, FileTransferStage.Encrypting, length, MaxBytes, progress, cancellation),
            cancellation, progress).ConfigureAwait(false);
    }

    internal static Task<FileStream> ReencryptAsync(Stream encrypted, byte[] oldKey, byte[] newKey, CancellationToken cancellation) =>
        EncryptTemporaryAsync(encrypted.Length, newKey, output => DecryptAsync(encrypted, output, oldKey, cancellation), cancellation);

    private static async Task<FileStream> EncryptTemporaryAsync(long maximumSize, byte[] key,
        Func<Stream, Task> writePlaintext, CancellationToken cancellation, IProgress<FileTransferProgress>? progress = null)
    {
        if (key.Length != 64 || maximumSize is < 0 or > MaxBytes + HeaderSize + 16) throw new VaultInputException();
        var folder = Path.GetTempPath();
        if (Path.GetPathRoot(folder) is { } drive && !drive.StartsWith(@"\\", StringComparison.Ordinal) &&
            new DriveInfo(drive).AvailableFreeSpace < maximumSize + HeaderSize + 16 + FreeSpaceReserve)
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
                await writePlaintext(crypto).ConfigureAwait(false);
                await crypto.FlushFinalBlockAsync(cancellation).ConfigureAwait(false);
            }

            progress?.Report(new(FileTransferStage.PreparingUpload));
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

    public static async Task DecryptAsync(Stream input, Stream output, byte[] key, CancellationToken cancellation,
        IProgress<FileTransferProgress>? progress = null)
    {
        if (!input.CanSeek || input.Length is < 33 or > MaxBytes + HeaderSize + 16)
            throw new VaultInputException();
        input.Position = 0;
        var prefix = new byte[1];
        await input.ReadExactlyAsync(prefix, cancellation).ConfigureAwait(false);
        var headerLength = prefix[0] switch
        {
            2 when key.Length == 64 => HeaderSize,
            0 when key.Length == 32 => 17,
            _ => throw new BitwardenException(BitwardenProblem.UnsupportedEncryption),
        };
        if (input.Length < headerLength + 16 || (input.Length - headerLength) % 16 != 0) throw new VaultInputException();
        input.Position = 0;
        var header = new byte[headerLength];
        await input.ReadExactlyAsync(header, cancellation).ConfigureAwait(false);
        var buffer = new byte[BufferSize];
        try
        {
            int length;
            var encryptedLength = input.Length - headerLength;
            if (header[0] == 2)
            {
                using var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, key.AsSpan(32));
                hmac.AppendData(header.AsSpan(1, 16));
                progress?.Report(new(FileTransferStage.Verifying, 0, encryptedLength));
                while ((length = await input.ReadAsync(buffer, cancellation).ConfigureAwait(false)) > 0)
                {
                    hmac.AppendData(buffer.AsSpan(0, length));
                    progress?.Report(new(FileTransferStage.Verifying, input.Position - headerLength, encryptedLength));
                }
                if (!CryptographicOperations.FixedTimeEquals(hmac.GetHashAndReset(), header.AsSpan(17)))
                    throw new CryptographicException("Attachment authentication failed.");
            }

            using var aes = Aes.Create();
            aes.SetKey(key.AsSpan(0, 32));
            aes.IV = header.AsSpan(1, 16).ToArray();
            input.Position = headerLength;
            await using var decrypt = new CryptoStream(input, aes.CreateDecryptor(), CryptoStreamMode.Read, leaveOpen: true);
            progress?.Report(new(FileTransferStage.Decrypting, 0, encryptedLength));
            while ((length = await decrypt.ReadAsync(buffer, cancellation).ConfigureAwait(false)) > 0)
            {
                await output.WriteAsync(buffer.AsMemory(0, length), cancellation).ConfigureAwait(false);
                progress?.Report(new(FileTransferStage.Decrypting, input.Position - headerLength, encryptedLength));
            }
        }
        finally { CryptographicOperations.ZeroMemory(buffer); }
    }
}
