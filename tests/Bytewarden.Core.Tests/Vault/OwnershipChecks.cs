using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Bytewarden.Core;

internal static class OwnershipChecks
{
    public static async Task RunAsync()
    {
        var token = CancellationToken.None;
        foreach (var mode in new (bool Wrapped, bool LegacyFile, int KeyBytes)[] { (true, false, 64), (false, true, 64), (true, true, 64), (false, true, 32), (true, true, 32) })
        {
            using var server = new OwnershipServer(mode.Wrapped, mode.LegacyFile, mode.KeyBytes);
            using var http = new HttpClient(server);
            using var session = server.Open(http);
            var source = session.ReadItems().Items.Single(i => i.Id == server.Personal);
            var oldFile = server.Files["old-file"].ToArray();
            using (var original = new MemoryStream())
            {
                await session.DownloadAttachmentAsync(source.Id, "old-file", original, token);
                Check(original.ToArray().AsSpan().SequenceEqual(OwnershipServer.PlainFile), "Original legacy attachment must use the user key even after item-key upgrade");
            }
            await session.MoveItemToOrganizationAsync(source.Id, source.Modified, server.Organization, [server.CollectionA], token);
            var moved = session.ReadItems().Items.Single(i => i.Id == source.Id);
            Check(moved.OrganizationId == server.Organization && moved.CollectionIds!.Single() == server.CollectionA,
                "Transfer must retain the project ID and assign its organization and collections");
            Check(session.ReadPassword(source.Id) == "synthetic transfer password"
                && session.ReadPasswordHistory(source.Id).Single().Password == "synthetic previous password"
                && session.ReadEditDraft(source.Id)!.CustomFields!.Single().Value == "synthetic hidden value"
                && session.ReadEditDraft(source.Id)!.Passkeys!.Single().RelyingParty == "Synthetic RP",
                "Transfer must preserve credentials, history, hidden fields and passkeys");
            var destinationKey = BitwardenCrypto.Decrypt(server.Source["key"]!.GetValue<string>(), server.OrganizationKey);
            try
            {
                Check(!CryptographicOperations.FixedTimeEquals(destinationKey, server.UserKey)
                    && (server.SourceKey is null || !CryptographicOperations.FixedTimeEquals(destinationKey, server.SourceKey)),
                    "Transfer must use an independent project key, never the user key");
                Check(BitwardenCrypto.DecryptText(server.Source["login"]!["futureEncryptedField"]!.GetValue<string>(), destinationKey) == "synthetic future field"
                    && server.Source["login"]!["futurePlainField"]!.GetValue<string>() == "preserved metadata", "Transfer must rewrap future encrypted fields and preserve plain metadata");
            }
            finally { CryptographicOperations.ZeroMemory(destinationKey); }
            var attachment = session.ReadAttachments(source.Id).Single();
            Check(attachment.Name == "synthetic.txt", "Attachment name must survive transfer");
            using var clear = new MemoryStream();
            await session.DownloadAttachmentAsync(source.Id, attachment.Id, clear, token);
            Check(clear.ToArray().AsSpan().SequenceEqual(OwnershipServer.PlainFile), "Transferred attachment bytes must decrypt exactly");
            if (mode.LegacyFile)
                Check(attachment.Id != "old-file" && !server.Files.ContainsKey("old-file")
                    && server.Events.IndexOf("upload") < server.Events.IndexOf("delete:old-file"),
                    "Legacy files must be uploaded successfully before deleting their original slot");
            else Check(server.Files["old-file"].AsSpan().SequenceEqual(oldFile), "Modern attachment ciphertext need not be downloaded or replaced");
            Check(server.ShareBody is not null && !server.ShareBody.Contains("synthetic transfer password", StringComparison.Ordinal),
                "Transfer payload must not contain plaintext credentials");
        }

        foreach (var example in new[] { (6, "bankAccount", "accountNumber", "Synthetic account number"),
            (7, "driversLicense", "licenseNumber", "Synthetic license number"), (8, "passport", "passportNumber", "Synthetic passport number") })
        {
            using var server = new OwnershipServer(); using var http = new HttpClient(server); using var session = server.Open(http);
            server.Source["type"] = example.Item1; server.Source.Remove("login");
            server.Source[example.Item2] = new JsonObject { [example.Item3] = server.EncryptSource(example.Item4),
                ["futureSecretDate"] = server.EncryptSource("2032-02-29") };
            await session.SyncAsync(token);
            var source = session.ReadItems().Items.Single(item => item.Id == server.Personal);
            await session.MoveItemToOrganizationAsync(source.Id, source.Modified, server.Organization, [server.CollectionA], token);
            Check(session.ReadEditDraft(source.Id)!.Fields[example.Item3] == example.Item4,
                "New-type secret fields must survive organization transfer");
            var key = BitwardenCrypto.Decrypt(server.Source["key"]!.GetValue<string>(), server.OrganizationKey);
            try { Check(BitwardenCrypto.DecryptText(server.Source[example.Item2]!["futureSecretDate"]!.GetValue<string>(), key) == "2032-02-29",
                "New-type future encrypted fields must be rewrapped during organization transfer"); }
            finally { CryptographicOperations.ZeroMemory(key); }
        }

        foreach (var legacyEndpoint in new[] { false, true })
        {
            using var server = new OwnershipServer { LegacyCollectionsEndpoint = legacyEndpoint };
            using var http = new HttpClient(server); using var session = server.Open(http);
            var item = session.ReadItems().Items.Single(i => i.Id == server.Shared);
            await session.UpdateItemCollectionsAsync(item.Id, item.Modified, [server.CollectionA, server.CollectionB], token);
            Check(session.ReadItems().Items.Single(i => i.Id == item.Id).CollectionIds!.Count == 2,
                "Both current and legacy collection endpoints must round-trip assignments");
            Check(server.Events.Contains(legacyEndpoint ? "collections-legacy" : "collections-v2"), "Expected collection endpoint was not used");
            item = session.ReadItems().Items.Single(i => i.Id == item.Id);
            var writes = server.Mutations;
            await RejectAsync<VaultInputException>(() => session.UpdateItemCollectionsAsync(item.Id, item.Modified, [server.ReadOnlyCollection], token));
            await RejectAsync<VaultInputException>(() => session.UpdateItemCollectionsAsync(item.Id, item.Modified, [server.HiddenCollection], token));
            await RejectAsync<VaultInputException>(() => session.UpdateItemCollectionsAsync(item.Id, item.Modified, [server.DefaultCollection], token));
            await RejectAsync<VaultInputException>(() => session.UpdateItemCollectionsAsync(item.Id, item.Modified, [server.CollectionA, server.CollectionA], token));
            Check(server.Mutations == writes, "Invalid collection changes must be rejected before mutation");
            await session.UpdateItemCollectionsAsync(item.Id, item.Modified, [], token);
            Check(!session.ReadItems().Items.Any(i => i.Id == item.Id) && session.ReadPassword(item.Id) is null,
                "Removing the final assignment must evict a project when the server withdraws access");
        }

        using (var server = new OwnershipServer { FailFinalSync = true })
        using (var http = new HttpClient(server))
        using (var session = server.Open(http))
        {
            var source = session.ReadItems().Items.Single(i => i.Id == server.Personal);
            await RejectAsync<VaultOperationCommittedException>(() => session.MoveItemToOrganizationAsync(source.Id, source.Modified,
                server.Organization, [server.CollectionA], token));
            Check(session.ReadPassword(source.Id) is null && !session.ReadItems().Items.Any(i => i.Id == source.Id),
                "A post-commit sync failure must never leave the old personal copy accessible");
            using var export = new MemoryStream();
            await session.ExportVaultAsync(VaultExportFormat.Json, null, export, token);
            Check(!Encoding.UTF8.GetString(export.ToArray()).Contains(source.Id.ToString(), StringComparison.Ordinal),
                "The stale copy must also be absent from exports");
        }

        using (var server = new OwnershipServer { FailShareResponseAfterCommit = true })
        using (var http = new HttpClient(server))
        using (var session = server.Open(http))
        {
            var source = session.ReadItems().Items.Single(i => i.Id == server.Personal);
            await RejectAsync<HttpRequestException>(() => session.MoveItemToOrganizationAsync(source.Id, source.Modified,
                server.Organization, [server.CollectionA], token));
            Check(server.Source["organizationId"]?.ToString() == server.Organization.ToString() && session.ReadPassword(source.Id) is null,
                "An ambiguous response after server commit must evict the personal copy");
            await session.SyncAsync(token);
            Check(session.ReadItems().Items.Single(i => i.Id == source.Id).OrganizationId == server.Organization,
                "A later sync must recover the authoritative organization-owned copy");
        }

        using (var server = new OwnershipServer())
        using (var http = new HttpClient(server))
        using (var session = server.Open(http))
        {
            var source = session.ReadItems().Items.Single(i => i.Id == server.Personal);
            foreach (var ids in new Guid[][] { [], [server.ReadOnlyCollection], [Guid.NewGuid()], [server.CollectionA, server.CollectionA] })
                await RejectAsync<VaultInputException>(() => session.MoveItemToOrganizationAsync(source.Id, source.Modified,
                    server.Organization, ids, token));
            server.BeforeSync = () => server.OrganizationEnabled = false;
            await RejectAsync<VaultInputException>(() => session.MoveItemToOrganizationAsync(source.Id, source.Modified,
                server.Organization, [server.CollectionA], token));
            Check(server.Mutations == 0, "Invalid destinations and revoked membership must be rejected before any attachment or ownership write");
        }

        foreach (var duringUpload in new[] { false, true })
        {
            using var server = new OwnershipServer(wrapped: true, legacyFile: true);
            using var http = new HttpClient(server); using var session = server.Open(http);
            using var cancellation = new CancellationTokenSource();
            if (duringUpload) server.OnUpload = cancellation.Cancel;
            else server.OnDownload = cancellation.Cancel;
            var source = session.ReadItems().Items.Single(i => i.Id == server.Personal);
            await RejectAsync<OperationCanceledException>(() => session.MoveItemToOrganizationAsync(source.Id, source.Modified,
                server.Organization, [server.CollectionA], cancellation.Token));
            Check(server.Source["organizationId"] is null && server.Files.ContainsKey("old-file")
                && !server.Events.Contains("delete:old-file"), $"Cancellation must retain the original attachment and personal owner; upload phase={duringUpload}; events={string.Join(',', server.Events)}");
            if (!duringUpload) Check(server.Mutations == 0, "Cancellation before allocation must not mutate data");
        }

        foreach (var failure in new[] { "upload", "delete", "corrupt", "lock", "stale", "share" })
        {
            using var server = new OwnershipServer(wrapped: true, legacyFile: true);
            using var http = new HttpClient(server); using var session = server.Open(http);
            var source = session.ReadItems().Items.Single(i => i.Id == server.Personal);
            switch (failure)
            {
                case "upload": server.FailUpload = true; break;
                case "delete": server.FailDeleteOld = true; break;
                case "corrupt": server.Files["old-file"][20] ^= 0x20; break;
                case "lock": server.OnDownload = session.Lock; break;
                case "stale": server.BeforeSync = () => server.Source["name"] = server.EncryptSource("Changed by another client"); break;
                case "share": server.FailShare = true; break;
            }
            Task Move() => session.MoveItemToOrganizationAsync(source.Id, source.Modified, server.Organization, [server.CollectionA], token);
            if (failure == "corrupt") await RejectAsync<CryptographicException>(Move);
            else if (failure is "lock" or "stale") await RejectAsync<VaultInputException>(Move);
            else await RejectAsync<HttpRequestException>(Move);
            Check(server.Source["organizationId"] is null, "A failed transfer must not claim an organization owner");
            if (failure is "upload" or "corrupt" or "lock" or "stale")
                Check(server.Files.ContainsKey("old-file") && !server.Events.Contains("delete:old-file"), "Original attachment must remain on pre-transfer failure");
            if (failure == "upload") Check(server.Source["attachments"]!.AsArray().Count == 1, "Failed upload reservation must be cleaned up");
            if (failure == "delete") Check(server.Files.Count == 2, "Both valid files must remain if old-slot deletion fails");
            if (failure is "corrupt" or "lock" or "stale") Check(server.Mutations == 0, "Authentication, lock and stale-state failures must not mutate data");
            if (failure == "share") Check(session.ReadPassword(source.Id) is null, "Ambiguous share failure must evict the stale local source");
        }
        Console.WriteLine("PASS: collection assignment and access loss; modern and legacy transfers with 32/64-byte user keys; history, passkeys and future fields; attachment authentication, migration ordering, rollback, stale edits, lock, upload/delete/share failures and post-commit sync failure.");
    }

    private static void Check(bool condition, string message) { if (!condition) throw new Exception(message); }
    private static async Task RejectAsync<T>(Func<Task> operation) where T : Exception
    {
        try { await operation(); } catch (T) { return; }
        throw new Exception("Expected ownership operation to fail: " + typeof(T).Name);
    }

    internal sealed class OwnershipServer : HttpMessageHandler
    {
        internal static readonly byte[] PlainFile = Encoding.UTF8.GetBytes("Synthetic attachment content\nNo real credentials or personal data.");
        internal readonly Guid Personal = Guid.NewGuid(), Shared = Guid.NewGuid(), Organization = Guid.NewGuid();
        internal readonly Guid CollectionA = Guid.NewGuid(), CollectionB = Guid.NewGuid(), ReadOnlyCollection = Guid.NewGuid(),
            HiddenCollection = Guid.NewGuid(), DefaultCollection = Guid.NewGuid();
        internal readonly byte[] UserKey, OrganizationKey = RandomNumberGenerator.GetBytes(64);
        internal readonly byte[]? SourceKey;
        internal readonly JsonObject Source, SharedSource;
        internal readonly Dictionary<string, byte[]> Files = [];
        internal readonly List<string> Events = [];
        internal int Mutations;
        internal bool LegacyCollectionsEndpoint, FailFinalSync, FailUpload, FailDeleteOld, FailShare, FailShareResponseAfterCommit;
        internal bool OrganizationEnabled = true;
        internal Action? OnDownload, OnUpload, OnAllocation, BeforeSync;
        internal string? ShareBody;
        internal string? ReturnedAttachmentId;
        private readonly Guid _user = Guid.NewGuid();
        private readonly AccountProfile _account = new(Guid.NewGuid(), "ownership@example.invalid", AccountServer.SelfHosted, "https://ownership.invalid");
        private readonly string _privateKey, _organizationKey;
        private bool _ownershipWritten, _sharedVisible = true;
        private int _slots;

        internal OwnershipServer(bool wrapped = true, bool legacyFile = false, int keyBytes = 64)
        {
            UserKey = RandomNumberGenerator.GetBytes(keyBytes);
            SourceKey = wrapped ? RandomNumberGenerator.GetBytes(64) : null;
            using var rsa = RSA.Create(2048);
            var pkcs8 = rsa.ExportPkcs8PrivateKey();
            try { _privateKey = Message(pkcs8, UserKey); }
            finally { CryptographicOperations.ZeroMemory(pkcs8); }
            _organizationKey = "3." + Convert.ToBase64String(rsa.Encrypt(OrganizationKey, RSAEncryptionPadding.OaepSHA256));
            Source = Item(Personal, SourceKey ?? UserKey);
            Source["key"] = SourceKey is null ? null : Message(SourceKey, UserKey);
            SharedSource = Item(Shared, OrganizationKey);
            SharedSource["organizationId"] = Organization.ToString();
            SharedSource["collectionIds"] = new JsonArray(CollectionA.ToString());
            var fileKey = legacyFile ? null : RandomNumberGenerator.GetBytes(64);
            try
            {
                Files["old-file"] = FileBytes(PlainFile, fileKey ?? UserKey);
                Source["attachments"] = new JsonArray((JsonNode)new JsonObject
                {
                    ["id"] = "old-file", ["fileName"] = EncryptSource("synthetic.txt"),
                    ["key"] = fileKey is null ? null : Message(fileKey, SourceKey ?? UserKey), ["size"] = Files["old-file"].Length.ToString(),
                });
            }
            finally { if (fileKey is not null) CryptographicOperations.ZeroMemory(fileKey); }
        }

        internal string EncryptSource(string value) => Text(value, SourceKey ?? UserKey);
        private static string Text(string value, byte[] key) => Message(Encoding.UTF8.GetBytes(value), key);
        private static string Message(byte[] value, byte[] key)
        {
            if (key.Length == 64) return BitwardenCrypto.EncryptMessage(value, key);
            using var aes = Aes.Create(); aes.Key = key; aes.GenerateIV();
            return "0." + Convert.ToBase64String(aes.IV) + "|" + Convert.ToBase64String(aes.EncryptCbc(value, aes.IV));
        }
        private static byte[] FileBytes(byte[] value, byte[] key)
        {
            var message = Message(value, key); var parts = message[2..].Split('|');
            using var file = new MemoryStream(); file.WriteByte((byte)(key.Length == 64 ? 2 : 0));
            file.Write(Convert.FromBase64String(parts[0]));
            if (key.Length == 64) file.Write(Convert.FromBase64String(parts[2]));
            file.Write(Convert.FromBase64String(parts[1])); return file.ToArray();
        }
        private static JsonObject Item(Guid id, byte[] key) => new()
        {
            ["id"] = id.ToString(), ["name"] = Text("Synthetic source", key), ["type"] = 1, ["edit"] = true, ["viewPassword"] = true,
            ["revisionDate"] = "2026-11-07T12:00:00Z", ["reprompt"] = 0,
            ["login"] = new JsonObject { ["username"] = Text("synthetic user", key), ["password"] = Text("synthetic transfer password", key),
                ["futureEncryptedField"] = Text("synthetic future field", key), ["futurePlainField"] = "preserved metadata",
                ["fido2Credentials"] = new JsonArray((JsonNode)new JsonObject { ["rpName"] = Text("Synthetic RP", key), ["userName"] = Text("Synthetic passkey user", key), ["keyValue"] = Text("synthetic passkey private material", key) }) },
            ["fields"] = new JsonArray((JsonNode)new JsonObject { ["name"] = Text("Hidden", key), ["value"] = Text("synthetic hidden value", key), ["type"] = 1 }),
            ["passwordHistory"] = new JsonArray((JsonNode)new JsonObject { ["password"] = Text("synthetic previous password", key) }),
        };

        internal VaultSession Open(HttpClient http) => new(new BitwardenClient(http), _account, "synthetic ownership token", null,
            new VaultSnapshot(_user, Snapshot()), UserKey.ToArray(), "synthetic envelope");
        private JsonElement Snapshot()
        {
            var collections = new JsonArray();
            foreach (var id in new[] { CollectionA, CollectionB, ReadOnlyCollection, HiddenCollection, DefaultCollection })
                collections.Add((JsonNode)new JsonObject { ["id"] = id.ToString(), ["organizationId"] = Organization.ToString(),
                    ["name"] = Text("Collection " + id.ToString("N")[..4], OrganizationKey), ["readOnly"] = id == ReadOnlyCollection,
                    ["hidePasswords"] = id == HiddenCollection, ["type"] = id == DefaultCollection ? 1 : 0 });
            var ciphers = new JsonArray(Source.DeepClone()); if (_sharedVisible) ciphers.Add(SharedSource.DeepClone());
            using var document = JsonDocument.Parse(new JsonObject
            {
                ["profile"] = new JsonObject { ["id"] = _user.ToString(), ["email"] = _account.Email, ["key"] = "synthetic envelope",
                    ["privateKey"] = _privateKey, ["organizations"] = new JsonArray((JsonNode)new JsonObject { ["id"] = Organization.ToString(),
                        ["name"] = "Synthetic team", ["key"] = _organizationKey, ["status"] = 2, ["enabled"] = OrganizationEnabled }) },
                ["ciphers"] = ciphers, ["collections"] = collections, ["folders"] = new JsonArray(),
            }.ToJsonString()); return document.RootElement.Clone();
        }
        private static HttpResponseMessage Json(JsonNode body) => new(HttpStatusCode.OK) { Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json") };
        private static HttpResponseMessage Empty() => new(HttpStatusCode.NoContent);
        private static HttpResponseMessage Failure() => new(HttpStatusCode.InternalServerError) { Content = new StringContent("{}") };
        private void Advance() => Source["revisionDate"] = DateTimeOffset.UtcNow.ToString("O");

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellation)
        {
            if (request.RequestUri?.Host != "ownership.invalid") throw new Exception("Unexpected ownership test destination");
            var path = request.RequestUri.AbsolutePath;
            if (path == "/api/sync")
            {
                var action = BeforeSync; BeforeSync = null; action?.Invoke();
                if (FailFinalSync && _ownershipWritten) return Failure();
                return new(HttpStatusCode.OK) { Content = new StringContent(Snapshot().GetRawText(), Encoding.UTF8, "application/json") };
            }
            if (path.StartsWith("/files/", StringComparison.Ordinal))
            {
                OnDownload?.Invoke(); return new(HttpStatusCode.OK) { Content = new ByteArrayContent(Files[path[7..]]) };
            }
            var parts = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 4 || parts[1] != "ciphers") throw new Exception("Unexpected ownership API request");
            if (parts[3].StartsWith("collections", StringComparison.Ordinal))
            {
                if (LegacyCollectionsEndpoint && parts[3] == "collections_v2") return new(HttpStatusCode.NotFound);
                Mutations++; Events.Add(parts[3] == "collections_v2" ? "collections-v2" : "collections-legacy");
                var payload = JsonNode.Parse(await request.Content!.ReadAsStringAsync(cancellation))!.AsObject();
                SharedSource["collectionIds"] = payload["collectionIds"]!.DeepClone();
                _sharedVisible = SharedSource["collectionIds"]!.AsArray().Count > 0; _ownershipWritten = true;
                return Empty();
            }
            if (parts[3] == "share")
            {
                Mutations++; ShareBody = await request.Content!.ReadAsStringAsync(cancellation);
                if (FailShare) return Failure();
                var envelope = JsonNode.Parse(ShareBody)!.AsObject(); var cipher = envelope["cipher"]!.AsObject();
                Check(DateTimeOffset.Parse(cipher["lastKnownRevisionDate"]!.ToString()) == DateTimeOffset.Parse(Source["revisionDate"]!.ToString()),
                    "Transfer must send the latest post-migration revision");
                foreach (var pair in cipher) if (pair.Key != "attachments2") Source[pair.Key] = pair.Value?.DeepClone();
                if (cipher["attachments2"] is JsonObject metadata)
                    foreach (var record in Source["attachments"]!.AsArray().OfType<JsonObject>())
                    {
                        var update = metadata[record["id"]!.ToString()]!.AsObject();
                        record["fileName"] = update["fileName"]!.DeepClone(); record["key"] = update["key"]!.DeepClone();
                    }
                Source["collectionIds"] = envelope["collectionIds"]!.DeepClone(); _ownershipWritten = true; Advance();
                return FailShareResponseAfterCommit ? Failure() : Empty();
            }
            if (parts[3] != "attachment" || parts.Length != 5) throw new Exception("Unexpected attachment route");
            var attachment = parts[4]; var records = Source["attachments"]!.AsArray();
            if (request.Method == HttpMethod.Get) return Json(new JsonObject { ["id"] = attachment, ["url"] = "https://ownership.invalid/files/" + attachment });
            Mutations++;
            if (request.Method == HttpMethod.Post && attachment == "v2")
            {
                Events.Add("allocate");
                var allocation = JsonNode.Parse(await request.Content!.ReadAsStringAsync(cancellation))!.AsObject();
                var id = "upgraded-" + ++_slots; allocation["id"] = id; records.Add((JsonNode)allocation); Advance();
                OnAllocation?.Invoke();
                return Json(new JsonObject { ["attachmentId"] = ReturnedAttachmentId ?? id, ["fileUploadType"] = 0 });
            }
            if (request.Method == HttpMethod.Post)
            {
                if (FailUpload) return Failure();
                var data = await request.Content!.ReadAsByteArrayAsync(cancellation);
                var boundary = request.Content.Headers.ContentType!.Parameters.Single(p => p.Name == "boundary").Value!.Trim('"');
                var start = data.AsSpan().IndexOf("\r\n\r\n"u8) + 4;
                var end = data.AsSpan().LastIndexOf(Encoding.ASCII.GetBytes("\r\n--" + boundary));
                Check(start >= 4 && end > start, "Synthetic multipart upload framing is invalid");
                Files[attachment] = data.AsSpan(start, end - start).ToArray(); Events.Add("upload"); OnUpload?.Invoke(); return Empty();
            }
            if (request.Method == HttpMethod.Delete)
            {
                if (attachment == "old-file" && FailDeleteOld) return Failure();
                if (attachment == "old-file") Check(Events.Contains("upload"), "Original file was deleted before uploading its replacement");
                Events.Add("delete:" + attachment);
                records.Remove(records.Single(r => r!["id"]!.ToString() == attachment)); Files.Remove(attachment); Advance(); return Empty();
            }
            throw new Exception("Unexpected ownership request method");
        }
        protected override void Dispose(bool disposing)
        {
            if (disposing) { CryptographicOperations.ZeroMemory(UserKey); CryptographicOperations.ZeroMemory(OrganizationKey); if (SourceKey is not null) CryptographicOperations.ZeroMemory(SourceKey); }
            base.Dispose(disposing);
        }
    }
}
