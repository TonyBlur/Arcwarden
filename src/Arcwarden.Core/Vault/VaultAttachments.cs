using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Arcwarden.Core;

public sealed record VaultAttachment(string Id, string Name, string? Size);

public sealed partial class VaultSession
{
    public const long MaximumAttachmentBytes = SendFile.MaxBytes;
    public IReadOnlyList<VaultAttachment> ReadAttachments(Guid item)
    {
        lock (_state)
        {
            var cipher = RequireAttachmentCipher(item);
            var vaultKey = RequireVaultKey();
            byte[]? itemKey = null;
            try
            {
                itemKey = ItemKey(cipher, vaultKey);
                return cipher.Array("attachments").Where(a => ValidAttachmentId(a.Text("id")))
                    .Select(a => new VaultAttachment(a.Text("id")!,
                        BitwardenCrypto.DecryptText(a.Text("fileName"), itemKey ?? vaultKey) ?? a.Text("id")!,
                        a.Text("sizeName"))).ToArray();
            }
            finally
            {
                if (itemKey is not null) CryptographicOperations.ZeroMemory(itemKey);
                CryptographicOperations.ZeroMemory(vaultKey);
            }
        }
    }

    public Task DownloadAttachmentAsync(Guid item, string attachment, Stream destination, CancellationToken cancellation) =>
        DownloadAttachmentAsync(item, attachment, destination, cancellation, progress: null);

    public Task DownloadAttachmentAsync(Guid item, string attachment, Stream destination, CancellationToken cancellation,
        IProgress<FileTransferProgress>? progress) =>
        ProcessAttachmentAsync(item, attachment, (encrypted, key, _) =>
            SendFile.DecryptAsync(encrypted, destination, key, cancellation, progress), cancellation, progress: progress);

    private async Task ProcessAttachmentAsync(Guid item, string attachment, Func<FileStream, byte[], string?, Task> process,
        CancellationToken cancellation, JsonElement? exportRecord = null, IProgress<FileTransferProgress>? progress = null)
    {
        if (!ValidAttachmentId(attachment)) throw new VaultInputException();
        var forExport = exportRecord.HasValue;
        byte[] fileKey;
        string? fileName = null;
        long epoch;
        lock (_state)
        {
            epoch = _itemAccessEpoch;
            var cipher = RequireAttachmentCipher(item, forExport: forExport);
            var record = AttachmentRecord(cipher);
            var vaultKey = RequireVaultKey();
            byte[]? itemKey = null;
            try
            {
                itemKey = ItemKey(cipher, vaultKey);
                if (forExport)
                    fileName = BitwardenCrypto.DecryptText(record.Text("fileName"), itemKey ?? vaultKey) ?? attachment;
                fileKey = record.Text("key") is { Length: > 0 } wrapped
                    ? BitwardenCrypto.UnwrapSymmetricKey(wrapped, itemKey ?? vaultKey)
                    : (cipher.Text("organizationId") is null ? vaultKey : itemKey ?? vaultKey).ToArray();
            }
            finally
            {
                if (itemKey is not null) CryptographicOperations.ZeroMemory(itemKey);
                CryptographicOperations.ZeroMemory(vaultKey);
            }
        }
        try
        {
            var response = await WithAccessAsync(token => _client.SendAsync(_account, token, HttpMethod.Get,
                $"ciphers/{item}/attachment/{attachment}", null, cancellation), cancellation,
                allowV2: true, accessEpoch: epoch).ConfigureAwait(false);
            if (response.Text("id") != attachment) throw new VaultInputException();
            await using var encrypted = await _client.FetchAttachmentFileAsync(_account, response.Text("url"), cancellation, progress)
                .ConfigureAwait(false);
            EnsureAttachmentAccess();
            await process(encrypted, fileKey, fileName).ConfigureAwait(false);
            EnsureAttachmentAccess();
        }
        finally { CryptographicOperations.ZeroMemory(fileKey); }

        JsonElement AttachmentRecord(JsonElement cipher)
        {
            var record = cipher.Array("attachments").FirstOrDefault(entry => entry.Text("id") == attachment);
            if (record.ValueKind != JsonValueKind.Object || exportRecord is { } expected
                && (record.Text("key") != expected.Text("key") || record.Text("fileName") != expected.Text("fileName")))
                throw new VaultInputException();
            return record;
        }

        void EnsureAttachmentAccess()
        {
            cancellation.ThrowIfCancellationRequested();
            lock (_state)
            {
                if (_key is null || epoch != _itemAccessEpoch) throw new BitwardenException(BitwardenProblem.SessionExpired);
                var current = RequireAttachmentCipher(item, forExport: forExport);
                if (forExport) _ = AttachmentRecord(current);
            }
        }
    }

    public Task AddAttachmentAsync(Guid item, string path, CancellationToken cancellation) =>
        AddAttachmentAsync(item, path, cancellation, progress: null);

    public async Task AddAttachmentAsync(Guid item, string path, CancellationToken cancellation, IProgress<FileTransferProgress>? progress)
    {
        var fileName = Path.GetFileName(path);
        if (string.IsNullOrWhiteSpace(fileName) || fileName.Length > 255) throw new VaultInputException();
        cancellation.ThrowIfCancellationRequested();
        long epoch;
        HashSet<string> existingIds;
        lock (_state)
        {
            var cipher = RequireAttachmentCipher(item, write: true);
            RequireUniqueAttachmentName(item, fileName);
            epoch = _itemAccessEpoch;
            existingIds = cipher.Array("attachments").Select(record => record.Text("id")).OfType<string>().ToHashSet(StringComparer.Ordinal);
        }
        var fileKey = RandomNumberGenerator.GetBytes(64);
        string? attachment = null;
        string? allocationToken = null;
        try
        {
            await using var encrypted = await SendFile.EncryptAsync(path, fileKey, cancellation, progress).ConfigureAwait(false);
            JsonObject payload;
            string fingerprint;
            lock (_state)
            {
                if (epoch != _itemAccessEpoch) throw new VaultInputException();
                var cipher = RequireAttachmentCipher(item, write: true);
                RequireUniqueAttachmentName(item, fileName);
                fingerprint = EditFingerprint(cipher);
                var vaultKey = RequireVaultKey();
                byte[]? itemKey = null;
                try
                {
                    itemKey = ItemKey(cipher, vaultKey);
                    var key = itemKey ?? vaultKey;
                    if (_v2Keys is not null && key.Length == 32) throw new VaultInputException();
                    payload = new JsonObject
                    {
                        ["fileName"] = EncryptVaultText(fileName, key),
                        ["key"] = BitwardenCrypto.WrapSymmetricKey(fileKey, key),
                        ["fileSize"] = encrypted.Length,
                        ["lastKnownRevisionDate"] = cipher.Text("revisionDate"),
                    };
                }
                finally
                {
                    if (itemKey is not null) CryptographicOperations.ZeroMemory(itemKey);
                    CryptographicOperations.ZeroMemory(vaultKey);
                }
            }
            var allocation = await WithAccessAsync(async token =>
            {
                lock (_state)
                {
                    if (epoch != _itemAccessEpoch || EditFingerprint(RequireAttachmentCipher(item, write: true)) != fingerprint)
                        throw new VaultInputException();
                    RequireUniqueAttachmentName(item, fileName);
                }
                cancellation.ThrowIfCancellationRequested();
                // Once dispatched, finish reading this small allocation response even
                // if the caller cancels. Its ID is needed to remove the reserved slot.
                using var allocationTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(45));
                var response = await _client.SendAsync(_account, token, HttpMethod.Post,
                    $"ciphers/{item}/attachment/v2", payload, allocationTimeout.Token).ConfigureAwait(false);
                allocationToken = token;
                return response;
            }, cancellation, allowV2: true, accessEpoch: epoch).ConfigureAwait(false);
            var allocated = allocation.Text("attachmentId");
            // A malformed response must never turn failure cleanup into deletion of
            // a pre-existing attachment, or upload over its existing file slot.
            if (!ValidAttachmentId(allocated) || existingIds.Contains(allocated!)) throw new VaultInputException();
            attachment = allocated;
            await WithAccessAsync(token =>
            {
                lock (_state)
                    if (epoch != _itemAccessEpoch || EditFingerprint(RequireAttachmentCipher(item, write: true)) != fingerprint)
                        throw new VaultInputException();
                cancellation.ThrowIfCancellationRequested();
                return _client.UploadAttachmentFileAsync(_account, token, item, attachment!, allocation, encrypted, cancellation, progress);
            }, cancellation, allowV2: true, accessEpoch: epoch).ConfigureAwait(false);
            attachment = null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(fileKey);
            if (allocationToken is not null && ValidAttachmentId(attachment))
            {
                using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                try
                {
                    await _client.SendAsync(_account, allocationToken, HttpMethod.Delete,
                        $"ciphers/{item}/attachment/{attachment}", null, cleanup.Token, expectJson: false).ConfigureAwait(false);
                }
                catch (Exception error) when (error is HttpRequestException or BitwardenException or OperationCanceledException) { }
            }
        }
    }

    public Task RemoveAttachmentAsync(Guid item, string attachment, CancellationToken cancellation)
    {
        if (!ValidAttachmentId(attachment)) throw new VaultInputException();
        long epoch;
        lock (_state)
        {
            RequireRemoval();
            epoch = _itemAccessEpoch;
        }
        return WithAccessAsync(token =>
        {
            lock (_state)
            {
                if (epoch != _itemAccessEpoch) throw new VaultInputException();
                RequireRemoval();
            }
            cancellation.ThrowIfCancellationRequested();
            return _client.SendAsync(_account, token, HttpMethod.Delete, $"ciphers/{item}/attachment/{attachment}",
                null, cancellation, expectJson: false);
        }, cancellation, allowV2: true, accessEpoch: epoch);

        void RequireRemoval()
        {
            var cipher = RequireAttachmentCipher(item, write: true);
            if (!AllowsMutation(cipher, VaultMutation.Trash) || !cipher.Array("attachments").Any(a => a.Text("id") == attachment))
                throw new VaultInputException();
        }
    }

    private void RequireUniqueAttachmentName(Guid item, string name)
    {
        if (ReadAttachments(item).Any(attachment => string.Equals(attachment.Name, name, StringComparison.Ordinal)))
            throw new VaultInputException();
    }

    private JsonElement RequireAttachmentCipher(Guid item, bool write = false, bool forExport = false)
    {
        var cipher = FindCipher(item);
        var canExport = forExport && cipher.Field("organizationId").ValueKind is JsonValueKind.Null or JsonValueKind.Undefined
            && cipher.Text("deletedDate") is null && HasReadPermission(cipher) && CanViewPasswords(cipher)
            && !PersonalExportDisabled() && !RestrictedPersonalItemTypes().Contains(cipher.Number("type"));
        if (_key is null || cipher.ValueKind != JsonValueKind.Object || !(forExport ? canExport : CanReadSecrets(cipher))
            || (write && !SupportsAttachmentWrites(cipher))) throw new VaultInputException();
        return cipher;
    }

    private bool SupportsAttachmentWrites(JsonElement cipher) =>
        _v2Keys is null ? HasEditPermission(cipher) : CanEditVaultItem(cipher, cipher.Number("type"));

    private static bool ValidAttachmentId(string? id) => id is { Length: > 0 and <= 128 }
        && id.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');
}

public sealed partial class BitwardenClient
{
    internal async Task<FileStream> FetchAttachmentFileAsync(AccountProfile account, string? address, CancellationToken cancellation,
        IProgress<FileTransferProgress>? progress = null)
    {
        if (string.IsNullOrWhiteSpace(address) || !Uri.TryCreate(new Uri(account.ServerUrl + "/"), address, out var uri)
            || uri.Scheme != "https" || uri.UserInfo.Length > 0)
            throw new BitwardenException(BitwardenProblem.InvalidServerResponse);
        progress?.Report(new(FileTransferStage.Downloading));
        using var response = await (ReferenceEquals(_http, DefaultHttp) ? SendUploads : _http)
            .GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, cancellation).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        const long limit = SendFile.MaxBytes + 65;
        var size = response.Content.Headers.ContentLength;
        if (size is <= 0 or > limit) throw new VaultInputException();
        var folder = Path.GetTempPath();
        if (Path.GetPathRoot(folder) is { } drive && !drive.StartsWith(@"\\", StringComparison.Ordinal)
            && new DriveInfo(drive).AvailableFreeSpace < (size ?? limit) + 512L * 1024 * 1024)
            throw new IOException("Not enough temporary storage.");

        var output = new FileStream(Path.Combine(folder, Path.GetRandomFileName()), FileMode.CreateNew, FileAccess.ReadWrite,
            FileShare.None, 65536, FileOptions.Asynchronous | FileOptions.DeleteOnClose);
        try
        {
            await using var stream = await response.Content.ReadAsStreamAsync(cancellation).ConfigureAwait(false);
            await FileTransferStreams.CopyAsync(stream, output, FileTransferStage.Downloading, size, limit, progress, cancellation)
                .ConfigureAwait(false);
            output.Position = 0;
            return output;
        }
        catch
        {
            await output.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    internal async Task<bool> UploadAttachmentFileAsync(AccountProfile account, string token, Guid item, string attachment,
        JsonElement allocation, Stream file, CancellationToken cancellation, IProgress<FileTransferProgress>? progress = null)
    {
        var kind = allocation.Number("fileUploadType");
        using var request = new HttpRequestMessage();
        var content = new EncryptedUploadContent(file, progress, cancellation);
        content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        if (kind == 0)
        {
            request.Method = HttpMethod.Post;
            request.RequestUri = new Uri(Api(account, $"ciphers/{item}/attachment/{attachment}"));
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            var form = new MultipartFormDataContent();
            form.Add(content, "data", "attachment.bin");
            request.Content = form;
        }
        else if (kind == 1 && Uri.TryCreate(allocation.Text("url"), UriKind.Absolute, out var upload) &&
            upload.Scheme == "https" && upload.UserInfo.Length == 0)
        {
            request.Method = HttpMethod.Put;
            request.RequestUri = upload;
            request.Headers.TryAddWithoutValidation("x-ms-blob-type", "BlockBlob");
            request.Content = content;
        }
        else
        {
            content.Dispose();
            throw new BitwardenException(BitwardenProblem.InvalidServerResponse);
        }
        using var response = await (ReferenceEquals(_http, DefaultHttp) ? SendUploads : _http)
            .SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellation).ConfigureAwait(false);
        if (kind == 0 && response.StatusCode == HttpStatusCode.Unauthorized) throw new BitwardenException(BitwardenProblem.SessionExpired);
        response.EnsureSuccessStatusCode();
        return true;
    }
}
