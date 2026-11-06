using System.Buffers.Text;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Bytewarden.Core;

public sealed record SendEntry(Guid Id, string Name, int Type, int Views, DateTimeOffset? DeletesAt, bool Inactive,
    string? PrivateNote = null);

public sealed record SendDraft(string Name, string Text, string? FilePath, TimeSpan Lifetime, string Password,
    int? MaxViews, bool HideText, bool HideEmail, string? Recipients = null, string? PrivateNote = null);

public sealed class SendInputException : Exception;

public sealed partial class VaultSession
{
    public async Task<SendEntry[]> ListSendsAsync(CancellationToken cancellation)
    {
        var response = await RequestSendAsync(HttpMethod.Get, "sends", cancellation).ConfigureAwait(false);
        var key = RequireSendKey();
        try
        {
            return response.Array("data").Select(item =>
            {
                try { return ReadSend(item, key); }
                catch (Exception error) when (error is BitwardenException or CryptographicException or FormatException)
                { return null; }
            }).OfType<SendEntry>().OrderBy(entry => entry.Name, StringComparer.CurrentCultureIgnoreCase).ToArray();
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    public async Task<string> SendLinkAsync(Guid id, CancellationToken cancellation)
    {
        var response = await RequestSendAsync(HttpMethod.Get, $"sends/{id}", cancellation).ConfigureAwait(false);
        var key = RequireSendKey();
        try
        {
            if (response.Text("key") is not { Length: > 0 } wrapped) throw new BitwardenException(BitwardenProblem.InvalidServerResponse);
            var secret = BitwardenCrypto.Decrypt(wrapped, key);
            try { return SendLink(response, secret); }
            finally { CryptographicOperations.ZeroMemory(secret); }
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    public async Task DeleteSendAsync(Guid id, CancellationToken cancellation) =>
        _ = await RequestSendAsync(HttpMethod.Delete, $"sends/{id}", cancellation).ConfigureAwait(false);

    public async Task<SendEntry> CreateSendAsync(SendDraft draft, CancellationToken cancellation)
    {
        if (string.IsNullOrWhiteSpace(draft.Name) || draft.Lifetime < TimeSpan.FromMinutes(5) ||
            draft.Lifetime > TimeSpan.FromDays(30) || draft.MaxViews is <= 0 ||
            (draft.FilePath is null && string.IsNullOrEmpty(draft.Text)))
            throw new SendInputException();

        var userKey = RequireSendKey();
        var secret = RandomNumberGenerator.GetBytes(16);
        var contentKey = SendContentKey(secret);
        try
        {
            var name = draft.Name.Trim();
            var deletion = DateTimeOffset.UtcNow + draft.Lifetime;
            var recipients = ParseRecipients(draft.Recipients);
            if (recipients is not null && draft.Password.Length > 0) throw new SendInputException();
            var payload = new JsonObject
            {
                ["type"] = draft.FilePath is null ? 0 : 1,
                ["authType"] = recipients is not null ? 0 : draft.Password.Length > 0 ? 1 : 2,
                ["name"] = EncryptSendText(name, contentKey),
                ["key"] = BitwardenCrypto.EncryptMessage(secret, userKey),
                ["deletionDate"] = deletion,
                ["hideEmail"] = draft.HideEmail,
                ["maxAccessCount"] = draft.MaxViews,
            };
            if (recipients is not null) payload["emails"] = recipients;
            if (!string.IsNullOrWhiteSpace(draft.PrivateNote))
                payload["notes"] = EncryptSendText(draft.PrivateNote, contentKey);
            if (draft.Password.Length > 0)
            {
                var password = Encoding.UTF8.GetBytes(draft.Password);
                byte[]? hash = null;
                try
                {
                    hash = await Task.Run(() => Rfc2898DeriveBytes.Pbkdf2(password, secret, 100000,
                        HashAlgorithmName.SHA256, 32), cancellation).ConfigureAwait(false);
                    payload["password"] = Convert.ToBase64String(hash);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(password);
                    if (hash is not null) CryptographicOperations.ZeroMemory(hash);
                }
            }
            CryptographicOperations.ZeroMemory(userKey);

            JsonElement response;
            if (draft.FilePath is null)
            {
                payload["text"] = new JsonObject { ["text"] = EncryptSendText(draft.Text, contentKey), ["hidden"] = draft.HideText };
                response = await RequestSendAsync(HttpMethod.Post, "sends", cancellation, payload).ConfigureAwait(false);
                if (recipients is not null && response.Number("authType") != 0)
                {
                    if (Guid.TryParse(response.Text("id"), out var rejected))
                        await DeleteSendAsync(rejected, CancellationToken.None).ConfigureAwait(false);
                    throw new BitwardenException(BitwardenProblem.UnsupportedSignIn);
                }
            }
            else
            {
                await using var file = await SendFile.EncryptAsync(draft.FilePath, contentKey, cancellation).ConfigureAwait(false);
                payload["file"] = new JsonObject { ["fileName"] = EncryptSendText(Path.GetFileName(draft.FilePath), contentKey) };
                payload["fileLength"] = file.Length;
                var (allocation, reservationToken) = await WithAccessAsync(async token =>
                    (await _client.SendAsync(_account, token, HttpMethod.Post, "sends/file/v2", payload, cancellation)
                        .ConfigureAwait(false), token), cancellation).ConfigureAwait(false);
                response = allocation.Object("sendResponse");
                if (!Guid.TryParse(response.Text("id"), out var id)) throw new BitwardenException(BitwardenProblem.InvalidServerResponse);
                try
                {
                    if (recipients is not null && response.Number("authType") != 0)
                        throw new BitwardenException(BitwardenProblem.UnsupportedSignIn);
                    await WithAccessAsync(token => _client.UploadSendAsync(_account, token, id, allocation, file, cancellation),
                        cancellation).ConfigureAwait(false);
                }
                catch
                {
                    using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                    try
                    {
                        await _client.SendAsync(_account, reservationToken, HttpMethod.Delete, $"sends/{id}", null, cleanup.Token)
                            .ConfigureAwait(false);
                    }
                    catch (Exception error) when (error is HttpRequestException or BitwardenException or OperationCanceledException) { }
                    throw;
                }
            }

            if (!Guid.TryParse(response.Text("id"), out var sendId)) throw new BitwardenException(BitwardenProblem.InvalidServerResponse);
            return new(sendId, name, draft.FilePath is null ? 0 : 1, 0, deletion, false, draft.PrivateNote);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(userKey);
            CryptographicOperations.ZeroMemory(secret);
            CryptographicOperations.ZeroMemory(contentKey);
        }
    }

    private Task<JsonElement> RequestSendAsync(HttpMethod method, string path, CancellationToken cancellation, JsonObject? payload = null) =>
        WithAccessAsync(token => _client.SendAsync(_account, token, method, path, payload, cancellation), cancellation);

    private byte[] RequireSendKey()
    {
        var key = ExportUnlockKey() ?? throw new BitwardenException(BitwardenProblem.SessionExpired);
        if (key.Length == 64) return key;
        CryptographicOperations.ZeroMemory(key);
        throw new BitwardenException(BitwardenProblem.UnsupportedEncryption);
    }

    private static SendEntry? ReadSend(JsonElement item, byte[] key)
    {
        if (!Guid.TryParse(item.Text("id"), out var id) || item.Text("key") is not { Length: > 0 } wrapped) return null;
        var secret = BitwardenCrypto.Decrypt(wrapped, key);
        byte[]? contentKey = null;
        try
        {
            if (secret.Length != 16) return null;
            contentKey = SendContentKey(secret);
            var name = BitwardenCrypto.DecryptText(item.Text("name"), contentKey);
            if (string.IsNullOrEmpty(name)) return null;
            var deletes = ReadSendDate(item, "deletionDate");
            var expires = ReadSendDate(item, "expirationDate");
            var count = item.Number("accessCount");
            var max = item.Number("maxAccessCount");
            var now = DateTimeOffset.UtcNow;
            return new(id, name, item.Number("type"), count, deletes, item.Field("disabled").ValueKind == JsonValueKind.True
                || deletes <= now || expires <= now || (max > 0 && count >= max),
                BitwardenCrypto.DecryptText(item.Text("notes"), contentKey));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
            if (contentKey is not null) CryptographicOperations.ZeroMemory(contentKey);
        }
    }

    private string SendLink(JsonElement send, byte[] secret)
    {
        if (secret.Length != 16 || send.Text("accessId") is not { Length: 22 } access ||
            !access.All(character => char.IsAsciiLetterOrDigit(character) || character is '-' or '_'))
            throw new BitwardenException(BitwardenProblem.InvalidServerResponse);
        return $"{_account.Endpoints?.WebVault ?? _account.ServerUrl}/#/send/{access}/{Base64Url.EncodeToString(secret)}";
    }

    private static DateTimeOffset? ReadSendDate(JsonElement send, string property) =>
        DateTimeOffset.TryParse(send.Text(property), CultureInfo.InvariantCulture, DateTimeStyles.None, out var date) ? date : null;

    private static byte[] SendContentKey(byte[] secret) =>
        HKDF.DeriveKey(HashAlgorithmName.SHA256, secret, 64, "bitwarden-send"u8.ToArray(), "send"u8.ToArray());

    private static string EncryptSendText(string text, byte[] key)
    {
        var clear = Encoding.UTF8.GetBytes(text);
        try
        {
            var encrypted = BitwardenCrypto.EncryptMessage(clear, key);
            if (encrypted.Length > 1000) throw new SendInputException();
            return encrypted;
        }
        finally { CryptographicOperations.ZeroMemory(clear); }
    }

    private static string? ParseRecipients(string? input)
    {
        if (input is null) return null;
        var entries = input.Split([',', ';', '\n'], StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
            .Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        var joined = string.Join(',', entries);
        if (entries.Length == 0 || joined.Length > 2500 || entries.Any(entry => !AccountProfile.IsEmailValid(entry)))
            throw new SendInputException();
        return joined;
    }
}

public sealed partial class BitwardenClient
{
    private static readonly HttpClient SendUploads = new(new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false })
    {
        Timeout = TimeSpan.FromMinutes(15),
    };

    internal async Task<JsonElement> SendAsync(AccountProfile account, string token, HttpMethod method, string path,
        JsonObject? payload, CancellationToken cancellation, bool expectJson = true)
    {
        using var request = new HttpRequestMessage(method, Api(account, path));
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        if (payload is not null) request.Content = new StringContent(payload.ToJsonString(), Encoding.UTF8, "application/json");
        using var response = await _http.SendAsync(request, cancellation).ConfigureAwait(false);
        if (response.StatusCode == HttpStatusCode.Unauthorized) throw new BitwardenException(BitwardenProblem.SessionExpired);
        if (method != HttpMethod.Delete && expectJson) return await ReadAsync(response, cancellation).ConfigureAwait(false);
        if (method != HttpMethod.Delete || response.StatusCode != HttpStatusCode.NotFound) response.EnsureSuccessStatusCode();
        return default;
    }

    internal async Task<bool> UploadSendAsync(AccountProfile account, string token, Guid id, JsonElement allocation,
        Stream file, CancellationToken cancellation)
    {
        var kind = allocation.Number("fileUploadType");
        var fileId = allocation.Object("sendResponse").Object("file").Text("id");
        using var request = new HttpRequestMessage();
        file.Position = 0;
        // The request owns only the wrapper. The caller can rewind and retry the encrypted file after a 401.
        var stream = new StreamContent(new NonOwningSendStream(file));
        stream.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        if (kind == 0 && fileId is { Length: > 0 and <= 128 } &&
            fileId.All(character => char.IsAsciiLetterOrDigit(character) || character is '_' or '-'))
        {
            request.Method = HttpMethod.Post;
            request.RequestUri = new Uri(Api(account, $"sends/{id}/file/{fileId}"));
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            var form = new MultipartFormDataContent();
            form.Add(stream, "data", "send.bin");
            request.Content = form;
        }
        else if (kind == 1 && Uri.TryCreate(allocation.Text("url"), UriKind.Absolute, out var azure) && azure.Scheme == "https" &&
            azure.UserInfo.Length == 0)
        {
            request.Method = HttpMethod.Put;
            request.RequestUri = azure;
            request.Headers.TryAddWithoutValidation("x-ms-blob-type", "BlockBlob");
            request.Content = stream;
        }
        else
        {
            stream.Dispose();
            throw new BitwardenException(BitwardenProblem.InvalidServerResponse);
        }

        using var response = await (ReferenceEquals(_http, DefaultHttp) ? SendUploads : _http)
            .SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellation).ConfigureAwait(false);
        if (kind == 0 && response.StatusCode == HttpStatusCode.Unauthorized)
            throw new BitwardenException(BitwardenProblem.SessionExpired);
        response.EnsureSuccessStatusCode();
        return true;
    }
}
