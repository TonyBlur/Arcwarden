using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Arcwarden.Core;

internal static partial class V2SignInChecks
{
    private static async Task VerifySendsAsync(VaultSession session, V2SendServer server)
    {
        var cancellation = CancellationToken.None;
        using var official = Fixture("v2-sdk-send");
        var seed = JsonNode.Parse(official.RootElement.Object("send").GetRawText())!.AsObject();
        var seedId = Guid.Parse(seed["id"]!.GetValue<string>());
        server.Records.Add(seedId, seed);

        var list = await session.ListSendsAsync(cancellation);
        var item = list.Single();
        var draft = await session.ReadSendDraftAsync(seedId, cancellation);
        Assert(item.Name == "Official SDK V2 Send" && item.PrivateNote == "Official SDK private note"
            && draft.Text == "Official SDK fixture text" && draft.HideText && draft.MaxViews == 3
            && draft.Audience == SendAudience.Anyone && draft.HideEmail,
            "Arcwarden can read an independently generated official V2 Send");
        Assert((await session.SendLinkAsync(seedId, cancellation)).EndsWith("/" + official.RootElement.Text("secret"), StringComparison.Ordinal),
            "An official V2 Send retains its shareable link secret");

        var expires = DateTimeOffset.UtcNow.AddDays(1);
        var text = await session.CreateSendAsync(new SendDraft("V2 password text", "synthetic initial text", null,
            TimeSpan.FromDays(7), "synthetic access password", 2, true, true, PrivateNote: "synthetic private note", ExpiresAt: expires), cancellation);
        var original = server.Records[text.Id];
        var textLink = await session.SendLinkAsync(text.Id, cancellation);
        var wrapped = original["key"]!.GetValue<string>();
        Assert(wrapped.StartsWith("7.", StringComparison.Ordinal) && original["name"]!.ToString().StartsWith("2.", StringComparison.Ordinal)
            && original["text"]!["text"]!.ToString().StartsWith("2.", StringComparison.Ordinal)
            && original["notes"]!.ToString().StartsWith("2.", StringComparison.Ordinal)
            && original["password"]!.ToString() == "synthetic-server-password"
            && !server.LastWrite!.ToJsonString().Contains("synthetic ", StringComparison.Ordinal),
            "V2 uses COSE only for the owner key and keeps encrypted shareable content and password protection");
        var originalDraft = await session.ReadSendDraftAsync(text.Id, cancellation);
        Assert(originalDraft.Audience == SendAudience.Password && originalDraft.Text == "synthetic initial text"
            && originalDraft.PrivateNote == "synthetic private note" && originalDraft.ExpiresAt == expires,
            "V2 password-protected Send is readable in the owner view");
        var updated = await session.UpdateSendAsync(originalDraft with
        {
            Text = "synthetic edited text", Disabled = true, PrivateNote = "updated private note",
        }, cancellation);
        Assert(updated.Disabled && updated.PrivateNote == "updated private note"
            && (await session.SendLinkAsync(text.Id, cancellation)) == textLink && original["key"]!.GetValue<string>() == wrapped
            && !server.LastWrite!.ContainsKey("password"), "Editing preserves the Send link and existing password protection");
        await session.RemoveSendPasswordAsync(text.Id, cancellation);
        Assert((await session.ReadSendDraftAsync(text.Id, cancellation)).Audience == SendAudience.Anyone
            && (await session.SendLinkAsync(text.Id, cancellation)) == textLink, "Password removal keeps the original link");

        var recipients = await session.CreateSendAsync(new SendDraft("V2 email text", "synthetic email text", null,
            TimeSpan.FromDays(7), "", null, false, false, Recipients: "one@example.invalid; two@example.invalid"), cancellation);
        var recipientDraft = await session.ReadSendDraftAsync(recipients.Id, cancellation);
        Assert(recipientDraft.Audience == SendAudience.Email && recipientDraft.Recipients == "one@example.invalid,two@example.invalid",
            "V2 designated recipients use the normal email-verification access mode");
        var recipientLink = await session.SendLinkAsync(recipients.Id, cancellation);
        await session.UpdateSendAsync(recipientDraft, new SendAccessUpdate(SendAudience.Password, NewPassword: "set after email"), cancellation);
        var v2Password = await session.ReadSendDraftAsync(recipients.Id, cancellation);
        await session.UpdateSendAsync(v2Password, new SendAccessUpdate(SendAudience.Password, NewPassword: "replace V2 password"), cancellation);
        var v2Replacement = await session.ReadSendDraftAsync(recipients.Id, cancellation);
        await session.UpdateSendAsync(v2Replacement, new SendAccessUpdate(SendAudience.Anyone), cancellation);
        Assert((await session.ReadSendDraftAsync(recipients.Id, cancellation)).Audience == SendAudience.Anyone
            && await session.SendLinkAsync(recipients.Id, cancellation) == recipientLink,
            "Changing V2 access modes and replacing the password preserves the recipient link");

        var key = session.ExportUnlockKey()!;
        try
        {
            var damaged = seed.DeepClone().AsObject();
            var damagedId = Guid.NewGuid();
            damaged["id"] = damagedId.ToString();
            var bytes = Convert.FromBase64String(seed["key"]!.GetValue<string>()[2..]);
            bytes[^1] ^= 1;
            damaged["key"] = "7." + Convert.ToBase64String(bytes);
            server.Records.Add(damagedId, damaged);
            var wrongContentId = Guid.NewGuid();
            var wrongContent = seed.DeepClone().AsObject();
            wrongContent["id"] = wrongContentId.ToString();
            wrongContent["key"] = BitwardenCoseCrypto.EncryptText("wrong-content-16"u8, key);
            server.Records.Add(wrongContentId, wrongContent);
            Assert((await session.ListSendsAsync(cancellation)).All(entry => entry.Id != damagedId && entry.Id != wrongContentId),
                "Tampered and incorrectly typed owner envelopes cannot enter the Send list");
            foreach (var id in new[] { damagedId, wrongContentId })
            {
                try
                {
                    await session.SendLinkAsync(id, cancellation);
                    throw new InvalidOperationException("Invalid Send envelope must not produce a link");
                }
                catch (CryptographicException) { }
            }
            void Relock()
            {
                session.Lock();
                Assert(session.Unlock(key), "The fixture can unlock across an in-flight Send operation");
            }
            server.AfterDetail = Relock;
            await ExpectProblem(() => session.SendLinkAsync(text.Id, cancellation), BitwardenProblem.SessionExpired);
            server.AfterDetail = null;

            var directory = Path.Combine(Path.GetTempPath(), "arcwarden-v2-send-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(directory);
            var path = Path.Combine(directory, "synthetic-v2-send.txt");
            try
            {
                var plaintext = "synthetic shared V2 file contents"u8.ToArray();
                await File.WriteAllBytesAsync(path, plaintext, cancellation);
                var fileDraft = new SendDraft("V2 file Send", "", path, TimeSpan.FromDays(7), "", null, false, true);
                var progress = new TransferProgressProbe();
                var file = await session.CreateSendAsync(fileDraft, cancellation, progress);
                var fileLink = await session.SendLinkAsync(file.Id, cancellation);
                var uploaded = server.Uploads[file.Id];
                progress.Check(FileTransferStage.Encrypting, plaintext.Length, intermediate: false);
                progress.Check(FileTransferStage.Uploading, uploaded.Length, intermediate: false);
                Assert(progress.Reports[^1].Stage == FileTransferStage.AwaitingServer, "File Send reports server confirmation after each byte is written.");
                var fileRecord = server.Records[file.Id];
                var storedFile = fileRecord["file"]!.DeepClone();
                Assert(uploaded[0] == 2 && uploaded.AsSpan().IndexOf(plaintext) < 0
                    && fileRecord["fileLength"]!.GetValue<long>() == uploaded.Length
                    && (await session.ReadSendDraftAsync(file.Id, cancellation)).FileName == "synthetic-v2-send.txt",
                    "Direct upload sends authenticated file bytes and an encrypted filename");
                var fragment = Base64Url.DecodeFromChars(fileLink.AsSpan(fileLink.LastIndexOf('/') + 1));
                var fileKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, fragment, 64, "bitwarden-send"u8.ToArray(), "send"u8.ToArray());
                try
                {
                    using var clear = new MemoryStream();
                    await SendFile.DecryptAsync(new MemoryStream(uploaded), clear, fileKey, cancellation);
                    Assert(clear.ToArray().AsSpan().SequenceEqual(plaintext), "The recipient link opens the shared file");
                }
                finally { CryptographicOperations.ZeroMemory(fragment); CryptographicOperations.ZeroMemory(fileKey); }
                var editFile = await session.ReadSendDraftAsync(file.Id, cancellation);
                await session.UpdateSendAsync(editFile with { Name = "Edited V2 file Send" }, cancellation);
                Assert(JsonNode.DeepEquals(fileRecord["file"], storedFile) && await session.SendLinkAsync(file.Id, cancellation) == fileLink,
                    "Editing a file Send retains its uploaded file and link");

                var count = server.Records.Count;
                using (var cancelled = new CancellationTokenSource())
                {
                    server.AfterAllocation = cancelled.Cancel;
                    try
                    {
                        await session.CreateSendAsync(fileDraft, cancelled.Token);
                        throw new InvalidOperationException("The file Send must be cancelled.");
                    }
                    catch (OperationCanceledException) when (cancelled.IsCancellationRequested) { }
                    finally { server.AfterAllocation = null; }
                    Assert(server.Records.Count == count, "Cancellation during reservation removes the unfinished Send.");
                }
                server.AfterAllocation = Relock;
                await ExpectInput(() => session.CreateSendAsync(fileDraft, cancellation));
                server.AfterAllocation = null;
                Assert(server.Records.Count == count, "Locking between allocation and upload removes the reservation");
                server.FailUpload = true;
                try
                {
                    await session.CreateSendAsync(fileDraft, cancellation);
                    throw new InvalidOperationException("The fixture upload must fail");
                }
                catch (HttpRequestException error) when (error.StatusCode == HttpStatusCode.ServiceUnavailable) { }
                finally { server.FailUpload = false; }
                Assert(server.Records.Count == count, "An upload failure removes the reservation");
                server.AfterUpload = Relock;
                await ExpectProblem(() => session.CreateSendAsync(fileDraft, cancellation), BitwardenProblem.SessionExpired);
                server.AfterUpload = null;
                Assert(server.Records.Count == count, "Locking during upload removes the unfinished Send");

                if (Environment.GetEnvironmentVariable("ARCWARDEN_V2_SEND_FIXTURE") is { Length: > 0 } output)
                    await File.WriteAllTextAsync(output, new JsonObject
                    {
                        ["text"] = original.DeepClone(), ["textLink"] = textLink, ["file"] = fileRecord.DeepClone(),
                        ["fileLink"] = fileLink, ["encryptedFile"] = Convert.ToBase64String(uploaded),
                    }.ToJsonString(), cancellation);
                await session.DeleteSendAsync(file.Id, cancellation);
            }
            finally
            {
                File.Delete(path);
                Directory.Delete(directory);
            }
        }
        finally { CryptographicOperations.ZeroMemory(key); }
        await session.DeleteSendAsync(text.Id, cancellation);
        Assert((await session.ListSendsAsync(cancellation)).All(entry => entry.Id != text.Id), "Revocation removes the V2 text Send");
        Console.WriteLine("PASS: V2 Send owner and recipient encryption, official SDK fixture, access modes, edits, file upload, revocation, tamper and lock handling.");
    }

    private static async Task VerifyOfflineSendsAsync(VaultSession session, V2Server server, BitwardenClient client, string password)
    {
        var cancellation = CancellationToken.None;
        var online = (await session.ListSendsAsync(cancellation)).Single(entry => entry.Name == "Official SDK V2 Send");
        server.Sends.Records[online.Id]["deletionDate"] = DateTimeOffset.UtcNow.AddDays(2);
        server.Sends.Records[online.Id]["expirationDate"] = null;
        await session.SyncAsync(cancellation);
        var link = await session.SendLinkAsync(online.Id, cancellation);
        using var cache = new MemoryStream();
        await session.EncodeCache().WriteAsync(cache, cancellation);
        var image = cache.ToArray();
        Assert(!Encoding.UTF8.GetString(image).Contains("Official SDK private note", StringComparison.Ordinal),
            "The cached Send note remains encrypted on disk.");
        var before = server.Sends.Requests;
        using var offline = (await VaultSession.DecodeCacheAsync(client, session.CacheAccount, password, image, cancellation))!;
        var offlineSends = await offline.LoadSendListAsync(cancellation);
        var entry = offlineSends.Entries.Single(entry => entry.Id == online.Id);
        Assert((await offlineSends.SearchAsync("fixture text", 0, cancellation)).Single().Id == entry.Id,
            "V2 offline search decrypts the text of the authenticated Send");
        var draft = await offline.ReadSendDraftAsync(entry.Id, cancellation);
        Assert(offline.IsOffline && entry.PrivateNote == "Official SDK private note" && draft.Text == "Official SDK fixture text"
            && draft.HideText && draft.MaxViews == 3, "The encrypted Send survives offline restart with its protections and details.");
        Assert(!entry.Inactive && await offline.SendLinkAsync(entry.Id, cancellation) == link,
            "An active cached Send preserves its recipient link without network access.");
        await ExpectProblem(() => offline.UpdateSendAsync(draft with { DeletesAt = DateTimeOffset.UtcNow.AddDays(2), ExpiresAt = null },
            cancellation), BitwardenProblem.Offline);
        Assert(server.Sends.Requests == before, "Offline reads and rejected writes make no Send API requests.");

        server.PolicyFixtures.Add(new JsonObject { ["type"] = 6, ["enabled"] = true });
        await session.SyncAsync(cancellation);
        using (var restrictedCache = new MemoryStream())
        {
            await session.EncodeCache().WriteAsync(restrictedCache, cancellation);
            using var restricted = (await VaultSession.DecodeCacheAsync(client, session.CacheAccount, password,
                restrictedCache.ToArray(), cancellation))!;
            Assert((await restricted.ListSendsAsync(cancellation)).Any(send => send.Id == entry.Id),
                "A cached organization policy preserves the owner view.");
            await ExpectSendPolicy(() => restricted.SendLinkAsync(entry.Id, cancellation));
        }
        server.PolicyFixtures.Clear();
        Assert(server.Sends.Requests == before, "Cached link policy rejects an operation without a server request.");

        offline.Lock();
        await ExpectProblem(() => offline.ListSendsAsync(cancellation), BitwardenProblem.SessionExpired);
        Assert(await offline.UnlockWithMasterPasswordAsync(password, cancellation), "Local unlock restores the Send reader.");
        server.Sends.Records.Remove(entry.Id);
        await offline.SyncAsync(cancellation);
        Assert(!offline.IsOffline && (await offline.ListSendsAsync(cancellation)).All(item => item.Id != entry.Id),
            "Reconnection removes Send entries absent from the server.");
        Console.WriteLine("PASS: encrypted V2 Send browsing after restart, offline access guards, lock and server reconciliation.");
    }

    private sealed class V2SendServer
    {
        public Dictionary<Guid, JsonObject> Records { get; } = [];
        public Dictionary<Guid, byte[]> Uploads { get; } = [];
        public JsonObject? LastWrite { get; private set; }
        public int Requests { get; private set; }
        public Action? AfterDetail { get; set; }
        public Action? AfterCreate { get; set; }
        public Action? AfterAllocation { get; set; }
        public Action? AfterUpload { get; set; }
        public bool FailUpload { get; set; }
        private int _revision;

        private void Revise(JsonObject send) => send["revisionDate"] = DateTimeOffset.UtcNow.AddSeconds(++_revision).ToString("O");

        public async Task<HttpResponseMessage> ReplyAsync(HttpRequestMessage request, CancellationToken cancellation)
        {
            Requests++;
            var path = request.RequestUri!.AbsolutePath.Split('/', StringSplitOptions.RemoveEmptyEntries);
            var method = request.Method;
            Assert(request.Headers.Authorization?.Parameter == "synthetic-access-token", "Send owner endpoints require the account token");
            if (method == HttpMethod.Get && path is ["api", "sends"])
                return Reply(new JsonObject { ["data"] = new JsonArray(Records.Values.Select(send => send.DeepClone()).ToArray()) });
            if (method == HttpMethod.Post && (path is ["api", "sends"] or ["api", "sends", "file", "v2"]))
            {
                LastWrite = await ReadObjectAsync(request, cancellation);
                var send = LastWrite.DeepClone().AsObject();
                var id = Guid.NewGuid();
                send["id"] = id.ToString();
                send["accessId"] = Base64Url.EncodeToString(id.ToByteArray());
                send["accessCount"] = 0;
                if (send["password"] is not null) send["password"] = "synthetic-server-password";
                Revise(send);
                Records.Add(id, send);
                if (path.Length == 2)
                {
                    AfterCreate?.Invoke();
                    return Reply(send);
                }
                send["file"]!["id"] = "synthetic-file-id";
                send["file"]!["size"] = send["fileLength"]!.ToString();
                AfterAllocation?.Invoke();
                return Reply(new JsonObject { ["sendResponse"] = send.DeepClone(), ["fileUploadType"] = 0 });
            }

            if (path.Length < 3 || !Guid.TryParse(path[2], out var target) || !Records.TryGetValue(target, out var current))
                return new(HttpStatusCode.NotFound);
            if (path.Length == 3 && method == HttpMethod.Get)
            {
                AfterDetail?.Invoke();
                return Reply(current);
            }
            if (path.Length == 3 && method == HttpMethod.Delete)
            {
                Records.Remove(target);
                Uploads.Remove(target);
                return new(HttpStatusCode.NoContent);
            }
            if (path.Length == 3 && method == HttpMethod.Put)
            {
                LastWrite = await ReadObjectAsync(request, cancellation);
                foreach (var field in LastWrite)
                    if (field.Key is not ("authType" or "password" or "emails")) current[field.Key] = field.Value?.DeepClone();
                SendServerAuth.Apply(current, LastWrite, legacy: false, _revision);
                Revise(current);
                return Reply(current);
            }
            if (method == HttpMethod.Put && path is [_, _, _, "remove-password"])
            {
                current.Remove("password");
                current["authType"] = 2;
                Revise(current);
                return Reply(current);
            }
            if (method == HttpMethod.Post && path is [_, _, _, "file", "synthetic-file-id"]
                && request.Content is MultipartFormDataContent parts)
            {
                if (FailUpload) return new(HttpStatusCode.ServiceUnavailable);
                Uploads[target] = await parts.Single().ReadAsByteArrayAsync(cancellation);
                AfterUpload?.Invoke();
                return new(HttpStatusCode.NoContent);
            }
            throw new InvalidOperationException("Unexpected fixture Send request");
        }

        private static HttpResponseMessage Reply(JsonObject body) => new(HttpStatusCode.OK)
        {
            Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json"),
        };
    }
}
