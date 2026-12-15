using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Arcwarden.Core;

internal static class SendLifecycleChecks
{
    internal static async Task RunAsync()
    {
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
                new VaultSnapshot(server.UserId, snapshot.RootElement.Clone()), server.VaultKey.ToArray(), "fixture-wrapped-key");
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
            await Reject(() => session.UpdateSendAsync(latest, new SendAccessUpdate(SendAudience.Email), token));
            Assert(server.Writes == writes, "An email change without recipients is rejected before writing");
            var oldHash = server.Current["password"]!.ToString();
            var secret = System.Buffers.Text.Base64Url.DecodeFromChars(link.AsSpan(link.LastIndexOf('/') + 1));
            try
            {
                const string replacement = "fixture replacement password";
                await session.UpdateSendAsync(latest, new SendAccessUpdate(SendAudience.Password, NewPassword: replacement), token);
                var expectedHash = Rfc2898DeriveBytes.Pbkdf2(replacement, secret, 100000, HashAlgorithmName.SHA256, 32);
                Assert(!server.LastWrite!.ContainsKey("authType") && server.LastWrite["password"]!.ToString() == Convert.ToBase64String(expectedHash)
                    && server.Current["password"]!.ToString() != oldHash && await session.SendLinkAsync(created.Id, token) == link,
                    "Password replacement uses the compatible update, derives a fresh wire value, and preserves the link");
            }
            finally { CryptographicOperations.ZeroMemory(secret); }

            await session.RemoveSendPasswordAsync(created.Id, token);
            var open = await session.ReadSendDraftAsync(created.Id, token);
            Assert(open.Audience == SendAudience.Anyone, "Explicit remove-password operation must work");
            await Reject(() => session.UpdateSendAsync(open, new SendAccessUpdate(SendAudience.Password), token));
            await session.UpdateSendAsync(open, new SendAccessUpdate(SendAudience.Password, NewPassword: "protect this link"), token);
            var passwordProtected = await session.ReadSendDraftAsync(created.Id, token);
            Assert(passwordProtected.Audience == SendAudience.Password, "An existing public Send can gain a password");
            var beforePublish = server.Writes;
            await session.UpdateSendAsync(passwordProtected, new SendAccessUpdate(SendAudience.Anyone), token);
            Assert(server.Writes == beforePublish + (legacy ? 2 : 1)
                && (await session.ReadSendDraftAsync(created.Id, token)).Audience == SendAudience.Anyone,
                "Publishing removes the old password using the correct server-specific flow");

            var published = await session.ReadSendDraftAsync(created.Id, token);
            var emailAccess = new SendAccessUpdate(SendAudience.Email, "one@example.invalid; two@example.invalid; ONE@example.invalid");
            if (legacy)
            {
                var beforeUnsupported = server.Writes;
                try
                {
                    await session.UpdateSendAsync(published, emailAccess, token);
                    throw new InvalidOperationException("The legacy server must reject email protection");
                }
                catch (HttpRequestException error) when (error.StatusCode == HttpStatusCode.BadRequest) { }
                Assert(server.Writes == beforeUnsupported, "An unsupported email change cannot write to the legacy server");
            }
            else
            {
                await session.UpdateSendAsync(published, new SendAccessUpdate(SendAudience.Password, NewPassword: "password before email"), token);
                var beforeEmail = await session.ReadSendDraftAsync(created.Id, token);
                await session.UpdateSendAsync(beforeEmail, emailAccess, token);
                var email = await session.ReadSendDraftAsync(created.Id, token);
                Assert(email.Audience == SendAudience.Email && email.Recipients == "one@example.invalid,two@example.invalid"
                    && server.Current["password"] is null, "Switching to email clears the password and deduplicates recipients");
                await session.UpdateSendAsync(email, new SendAccessUpdate(SendAudience.Email, "replacement@example.invalid"), token);
                var editedEmail = await session.ReadSendDraftAsync(created.Id, token);
                Assert(editedEmail.Recipients == "replacement@example.invalid", "Editing the list replaces the authorized recipients");
                await session.UpdateSendAsync(editedEmail, new SendAccessUpdate(SendAudience.Password, NewPassword: "password after email"), token);
                var afterEmail = await session.ReadSendDraftAsync(created.Id, token);
                Assert(afterEmail.Audience == SendAudience.Password && afterEmail.Recipients is null,
                    "Switching to password clears previous recipients");
            }
            Assert(await session.SendLinkAsync(created.Id, token) == link, "Every access change keeps the same URL");
            passed++;

            var currentText = server.Current;
            server.SeedFile();
            var secondaryId = Guid.NewGuid();
            server.Current["id"] = secondaryId;
            server.Current["accessId"] = "sendaccx-factor-id";
            server.Extra = server.Current;
            server.Current = currentText;

            var searchList = await session.LoadSendListAsync(token);
            var searchRequests = server.Requests;
            async Task<Guid[]> Search(string query, int? type = null) =>
                (await searchList.SearchAsync(query, type, token)).Select(entry => entry.Id).ToArray();

            Assert(searchList.Entries[0].Id == secondaryId
                && (await Search(" changed name ")).SequenceEqual([created.Id, secondaryId]),
                "Title matches rank above another Send's private note");
            Assert((await Search("chánged text")).SequenceEqual([created.Id])
                && (await Search("changed note")).SequenceEqual([created.Id]), "Search finds accented text and private notes");
            Assert((await Search("fixture-file.txt", 1)).SequenceEqual([secondaryId])
                && (await Search("fixture-file.txt", 0)).Length == 0
                && (await Search("file-identifier")).SequenceEqual([secondaryId]), "File metadata respects the selected type");
            Assert((await Search(created.Id.ToString("D")[..8])).SequenceEqual([created.Id])
                && (await Search("sendaccx-factor")).SequenceEqual([secondaryId])
                && (await Search("sendacc")).Length == 0, "Identifier searches require at least eight characters");
            Assert((await Search("protect this link")).Length == 0 && server.Requests == searchRequests,
                "Search excludes access passwords and uses the loaded records without HTTP");
            using (var cancelled = new CancellationTokenSource())
            {
                cancelled.Cancel();
                try
                {
                    _ = await searchList.SearchAsync("changed text", null, cancelled.Token);
                    throw new Exception("Canceled Send search returned a result");
                }
                catch (OperationCanceledException) when (cancelled.IsCancellationRequested) { }
            }

            var draftAfterSearch = await session.ReadSendDraftAsync(created.Id, token);
            var updatedRecord = await session.UpdateSendRecordAsync(draftAfterSearch with { Text = "new searchable content" },
                new SendAccessUpdate(draftAfterSearch.Audience, draftAfterSearch.Recipients), token);
            var locallyUpdated = searchList.With(updatedRecord);
            Assert((await locallyUpdated.SearchAsync("new searchable content", 0, token)).Single().Id == created.Id
                && (await locallyUpdated.SearchAsync("changed text", 0, token)).Length == 0,
                "The edited text is immediately searchable and the old text is removed");
            Assert((await locallyUpdated.Without(created.Id).SearchAsync("new searchable content", null, token)).Length == 0,
                "Removing a Send removes its search result without fetching the list");
            var newRecord = await session.CreateSendRecordAsync(new("another record", "added searchable content", null,
                TimeSpan.FromDays(7), "", null, false, false), token, progress: null);
            Assert((await session.NewSendList(newRecord).SearchAsync("added searchable content", 0, token)).Single().Id == newRecord.Entry.Id,
                "A newly created Send is searchable using its encrypted write data");

            server.Extra = null;
            server.SeedFile();
            var fileDraft = await session.ReadSendDraftAsync(server.Id, token);
            var fileCiphertext = server.Current["file"]!.ToJsonString();
            await session.UpdateSendAsync(fileDraft with { Name = "renamed file Send", Disabled = true }, token);
            Assert(server.Current["file"]!.ToJsonString() == fileCiphertext, "Editing a file Send must not replace its file data");
            Assert((await session.ReadSendDraftAsync(server.Id, token)).FileName == "fixture-file.txt", "Encrypted file metadata must remain readable");
            passed++;

            await session.SyncAsync(token);
            server.ServicesUnavailable = true;
            try { _ = await session.ListSendsAsync(token); throw new Exception("An HTTP error was treated as a connection failure"); }
            catch (HttpRequestException error) when (error.StatusCode == HttpStatusCode.ServiceUnavailable) { }
            Assert(!session.IsOffline, "An explicit server error does not activate offline browsing.");
            server.ServicesUnavailable = false;
            server.Unreachable = true;
            var requests = server.Requests;
            var cachedList = await session.LoadSendListAsync(token);
            var cached = cachedList.Entries.Single();
            Assert((await cachedList.SearchAsync("fixture-file.txt", 1, token)).Single().Id == cached.Id,
                "Offline search finds encrypted file metadata from the synchronized snapshot");
            var cachedFile = await session.ReadSendDraftAsync(cached.Id, token);
            Assert(session.IsOffline && server.Requests == requests + 1 && cached.Name == "renamed file Send"
                && cachedFile.FileName == "fixture-file.txt" && cachedFile.Disabled,
                "Transport failure falls back to synchronized encrypted file metadata without another request");
            try { await session.DeleteSendAsync(cached.Id, token); throw new Exception("Offline Send deletion was allowed"); }
            catch (BitwardenException error) when (error.Problem == BitwardenProblem.Offline) { }
            try { _ = await session.SendLinkAsync(cached.Id, token); throw new Exception("A disabled cached Send allowed copying"); }
            catch (SendInputException) { }
            Assert(server.Requests == requests + 1, "Offline deletion and link checks never reach the server.");
            server.Unreachable = false;
            await session.SyncAsync(token);
            Assert(!session.IsOffline && (await session.ListSendsAsync(token)).Single().Id == cached.Id,
                "Reconnect returns to the live Send list.");
            passed++;

            session.Lock();
            try { await cachedList.SearchAsync("fixture-file.txt", null, token); throw new Exception("Locked session searched Send contents"); }
            catch (BitwardenException error) when (error.Problem == BitwardenProblem.SessionExpired) { }
            try { await session.ReadSendDraftAsync(server.Id, token); throw new Exception("Locked session returned decrypted Send data"); }
            catch (BitwardenException error) when (error.Problem == BitwardenProblem.SessionExpired) { }
            passed++;
        }
        Console.WriteLine($"PASS: {passed} Send regression groups (current and legacy servers). Encrypted transport, stable links, access protection, dates, concurrency, file metadata, and lock behavior.");
    }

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

    private sealed class SendServer(bool legacy) : HttpMessageHandler
    {
        public readonly byte[] VaultKey = RandomNumberGenerator.GetBytes(64);
        public readonly Guid Id = Guid.NewGuid();
        public readonly Guid UserId = Guid.NewGuid();
        public bool Unreachable;
        public bool ServicesUnavailable;
        public int Requests;
        public JsonObject Current = new();
        public JsonObject? Extra;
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
                    ["name"] = BitwardenCrypto.EncryptMessage("A file Send"u8, key),
                    ["notes"] = BitwardenCrypto.EncryptMessage("changed name in secondary note"u8, key),
                    ["file"] = new JsonObject { ["fileName"] = BitwardenCrypto.EncryptMessage("fixture-file.txt"u8, key), ["id"] = "file-identifier" },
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
            Requests++;
            if (Unreachable) throw new HttpRequestException(HttpRequestError.ConnectionError, "Synthetic connection loss");
            if (ServicesUnavailable) return new(HttpStatusCode.ServiceUnavailable);
            if (request.Method == HttpMethod.Get && path == "sync")
                return Reply(new JsonObject { ["profile"] = new JsonObject { ["id"] = UserId, ["email"] = "fixture@example.invalid" },
                    ["ciphers"] = new JsonArray(),
                    ["sends"] = new JsonArray(Current.DeepClone()) });
            if (request.Method == HttpMethod.Get && path == "sends")
                return Reply(new JsonObject { ["data"] = Extra is null
                    ? new JsonArray(Current.DeepClone()) : new JsonArray(Current.DeepClone(), Extra.DeepClone()) });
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
                if (legacy && LastWrite["emails"] is not null) return new(HttpStatusCode.BadRequest);
                if (request.Method == HttpMethod.Post) Current = LastWrite.DeepClone().AsObject();
                else
                {
                    foreach (var pair in LastWrite)
                        if (pair.Key is not ("authType" or "password" or "emails")) Current[pair.Key] = pair.Value?.DeepClone();
                }
                SendServerAuth.Apply(Current, LastWrite, legacy, _revision);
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
}
