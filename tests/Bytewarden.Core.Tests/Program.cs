using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Bytewarden.Core;

// The handler rejects all destinations except a synthetic .invalid server.
// These checks do not use live accounts or contact any external service.
var passed = 0;
foreach (var legacy in new[] { false, true })
{
    using var server = new SendServer(legacy);
    using var http = new HttpClient(server);
    var account = new AccountProfile(Guid.NewGuid(), "fixture@example.invalid", AccountServer.SelfHosted, "https://fixture.invalid");
    var client = new BitwardenClient(http);
    using var snapshot = JsonDocument.Parse("{}");
    using var session = new VaultSession(client, account, "fixture-token", null,
        new VaultSnapshot(Guid.NewGuid(), snapshot.RootElement.Clone()), server.VaultKey.ToArray(), "fixture-wrapped-key");
    var token = CancellationToken.None;
    var expires = DateTimeOffset.UtcNow.AddHours(2);
    var created = await session.CreateSendAsync(new("fixture private name", "fixture private text", null,
        TimeSpan.FromDays(7), "fixture access password", 5, true, true, PrivateNote: "fixture private note", ExpiresAt: expires), token);
    Assert(!server.LastWrite!["disabled"]!.GetValue<bool>(), "Create must send the required disabled field");
    Assert(DateTimeOffset.Parse(server.LastWrite["expirationDate"]!.GetValue<string>()) == expires, "Create must send expiration");
    Assert(!server.LastWrite.ToJsonString().Contains("fixture private"), "Send content must be encrypted on the wire");
    var link = await session.SendLinkAsync(created.Id, token);
    var draft = await session.ReadSendDraftAsync(created.Id, token);
    Assert(draft.Text == "fixture private text" && draft.PrivateNote == "fixture private note"
        && draft.Audience == SendAudience.Password && draft.MaxViews == 5 && draft.HideText, "Edit must read content and access settings");
    var updated = await session.UpdateSendAsync(draft with { Name = "fixture changed name", Text = "fixture changed text",
        PrivateNote = "fixture changed note", Disabled = true, HideEmail = false, MaxViews = 9 }, token);
    Assert(updated.Disabled && updated.Inactive && updated.Name == "fixture changed name", "Saved Send must report disabled status");
    Assert(!server.LastWrite!.ContainsKey("password"), "Editing must never re-hash the existing server password hash");
    Assert(await session.SendLinkAsync(created.Id, token) == link, "Edit must preserve the link and encryption key");
    var reread = await session.ReadSendDraftAsync(created.Id, token);
    Assert(reread.Text == "fixture changed text" && reread.PrivateNote == "fixture changed note"
        && reread.Audience == SendAudience.Password && !reread.HideEmail && reread.MaxViews == 9, "Saved content and protection must round-trip");
    passed++;

    var writes = server.Writes;
    await Reject(() => session.UpdateSendAsync(reread with { ExpiresAt = reread.DeletesAt.AddHours(1) }, token));
    await Reject(() => session.UpdateSendAsync(reread with { DeletesAt = DateTimeOffset.UtcNow.AddDays(32) }, token));
    await Reject(() => session.UpdateSendAsync(reread with { ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(-1) }, token));
    await Reject(() => session.UpdateSendAsync(reread with { MaxViews = 0 }, token));
    Assert(server.Writes == writes, "Invalid settings must not write to the server");
    passed++;

    server.AdvanceRevision();
    await Reject(() => session.UpdateSendAsync(reread with { Name = "stale edit" }, token));
    Assert(server.Writes == writes, "A stale edit must not overwrite another client's change");
    passed++;

    var latest = await session.ReadSendDraftAsync(created.Id, token);
    await Reject(() => session.UpdateSendAsync(latest with { Audience = SendAudience.Anyone }, token));
    Assert(server.Writes == writes, "Ordinary editing must not silently remove access protection");
    await session.RemoveSendPasswordAsync(created.Id, token);
    Assert((await session.ReadSendDraftAsync(created.Id, token)).Audience == SendAudience.Anyone, "Explicit remove-password operation must work");
    passed++;

    server.SeedFile();
    var fileDraft = await session.ReadSendDraftAsync(server.Id, token);
    var fileCiphertext = server.Current["file"]!.ToJsonString();
    await session.UpdateSendAsync(fileDraft with { Name = "renamed file Send", Disabled = true }, token);
    Assert(server.Current["file"]!.ToJsonString() == fileCiphertext, "Editing a file Send must not replace its file data");
    Assert((await session.ReadSendDraftAsync(server.Id, token)).FileName == "fixture-file.txt", "Encrypted file metadata must remain readable");
    passed++;

    session.Lock();
    try { await session.ReadSendDraftAsync(server.Id, token); throw new Exception("Locked session returned decrypted Send data"); }
    catch (BitwardenException error) when (error.Problem == BitwardenProblem.SessionExpired) { }
    passed++;
}
Console.WriteLine($"PASS: {passed} Send regression groups (current and legacy servers). Encrypted transport, stable links, access protection, dates, concurrency, file metadata, and lock behavior.");
await ItemAuthorizationChecks.RunAsync();
await OrganizationChecks.RunAsync();
await OwnershipChecks.RunAsync();
await AttachmentChecks.RunAsync();
await OfflineCacheChecks.RunAsync();
await VaultTypeChecks.RunAsync();
UnlockSyncChecks.Run();
await VaultCreationChecks.RunAsync();
await BrowserUnlockChecks.RunAsync();
await BrowserSdkChecks.RunAsync();
await VaultCoseChecks.RunAsync();
V2AccountStateChecks.Run();
await VaultBlobChecks.RunAsync();
await V2SignInChecks.RunAsync();

static void Assert(bool condition, string message)
{
    if (!condition) throw new Exception(message);
}

static async Task Reject(Func<Task> action)
{
    try { await action(); }
    catch (SendInputException) { return; }
    throw new Exception("Invalid Send edit was accepted");
}

sealed class SendServer(bool legacy) : HttpMessageHandler
{
    public readonly byte[] VaultKey = RandomNumberGenerator.GetBytes(64);
    public readonly Guid Id = Guid.NewGuid();
    public JsonObject Current = new();
    public JsonObject? LastWrite;
    public int Writes;
    private int _revision;

    public void AdvanceRevision() => Current["revisionDate"] = DateTimeOffset.UtcNow.AddSeconds(++_revision).ToString("O");

    public void SeedFile()
    {
        var secret = RandomNumberGenerator.GetBytes(16);
        var key = HKDF.DeriveKey(HashAlgorithmName.SHA256, secret, 64, "bitwarden-send"u8.ToArray(), "send"u8.ToArray());
        try
        {
            Current = new JsonObject
            {
                ["type"] = 1, ["key"] = BitwardenCrypto.EncryptMessage(secret, VaultKey),
                ["name"] = BitwardenCrypto.EncryptMessage("fixture file Send"u8, key),
                ["file"] = new JsonObject { ["fileName"] = BitwardenCrypto.EncryptMessage("fixture-file.txt"u8, key), ["id"] = "file-id" },
                ["deletionDate"] = DateTimeOffset.UtcNow.AddDays(7), ["disabled"] = false,
            };
            Enrich();
        }
        finally { CryptographicOperations.ZeroMemory(secret); CryptographicOperations.ZeroMemory(key); }
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        if (request.RequestUri?.Host != "fixture.invalid" || request.Headers.Authorization?.Parameter != "fixture-token")
            throw new Exception("Unexpected test destination or token");
        var path = request.RequestUri.AbsolutePath.TrimStart('/');
        if (path.StartsWith("api/", StringComparison.Ordinal)) path = path[4..];
        if (request.Method == HttpMethod.Get && path == $"sends/{Id}") return Reply(Current);
        if (request.Method == HttpMethod.Put && path == $"sends/{Id}/remove-password")
        {
            Writes++;
            Current.Remove("password");
            if (!legacy) Current["authType"] = 2;
            AdvanceRevision();
            return Reply(Current);
        }
        if (request.Method == HttpMethod.Post && path == "sends"
            || request.Method == HttpMethod.Put && path == $"sends/{Id}")
        {
            var raw = await request.Content!.ReadAsStringAsync(cancellation);
            LastWrite = JsonNode.Parse(raw)!.AsObject();
            if (!LastWrite.ContainsKey("disabled")) throw new Exception("Missing required disabled field");
            if (request.Method == HttpMethod.Post)
            {
                Current = LastWrite.DeepClone().AsObject();
                if (Current.ContainsKey("password")) Current["password"] = "fixture-server-password-hash";
            }
            else
            {
                foreach (var pair in LastWrite) Current[pair.Key] = pair.Value?.DeepClone();
            }
            Writes++;
            Enrich();
            return Reply(Current);
        }
        throw new Exception($"Unexpected test request: {request.Method} {path}");
    }

    private void Enrich()
    {
        Current["id"] = Id.ToString();
        Current["accessId"] = Convert.ToBase64String(Id.ToByteArray()).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        Current["accessCount"] = 0;
        if (legacy) Current.Remove("authType");
        else if (!Current.ContainsKey("authType")) Current["authType"] = 2;
        AdvanceRevision();
    }

    private static HttpResponseMessage Reply(JsonObject value) => new(HttpStatusCode.OK)
    {
        Content = new StringContent(value.ToJsonString(), Encoding.UTF8, "application/json"),
    };

    protected override void Dispose(bool disposing)
    {
        if (disposing) CryptographicOperations.ZeroMemory(VaultKey);
        base.Dispose(disposing);
    }
}
