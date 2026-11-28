using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Arcwarden.Core;

internal static class AttachmentChecks
{
    public static async Task RunAsync()
    {
        var token = CancellationToken.None;
        var directory = Path.Combine(Path.GetTempPath(), "arcwarden-attachment-check-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        var path = Path.Combine(directory, "synthetic-upload.txt");
        var duplicate = Path.Combine(directory, "synthetic.txt");
        var bytes = RandomNumberGenerator.GetBytes(3 * 65536 + 339);
        try
        {
            await File.WriteAllBytesAsync(path, bytes, token);
            foreach (var keyBytes in new[] { 32, 64 })
            {
                using var server = new OwnershipChecks.OwnershipServer(keyBytes: keyBytes);
                using var http = new HttpClient(server);
                using var session = server.Open(http);
                // Permission and duplicate checks must happen before opening the source file.
                await Reject<VaultInputException>(() => session.AddAttachmentAsync(server.Personal, duplicate, token));
                Check(server.Mutations == 0, "A duplicate name must not allocate storage or read the source file");
                var upload = new TransferProgressProbe();
                await session.AddAttachmentAsync(server.Personal, path, token, upload);
                await session.SyncAsync(token);
                var uploaded = session.ReadAttachments(server.Personal).Single(file => file.Name == "synthetic-upload.txt");
                var record = server.Source["attachments"]!.AsArray().Single(file => file!["id"]!.ToString() == uploaded.Id)!;
                var itemKey = server.SourceKey ?? server.UserKey;
                var fileKey = BitwardenCrypto.Decrypt(record["key"]!.GetValue<string>(), itemKey);
                try
                {
                    Check(fileKey.Length == 64 && !fileKey.AsSpan().SequenceEqual(itemKey)
                        && !server.Files[uploaded.Id].AsSpan().SequenceEqual(bytes),
                        "Uploaded file content must use an independent authenticated key and ciphertext");
                    var encrypted = server.Files[uploaded.Id];
                    upload.Check(FileTransferStage.Encrypting, bytes.Length, intermediate: true);
                    upload.Check(FileTransferStage.Uploading, encrypted.Length, intermediate: true);
                    Check(upload.Reports.Select(value => value.Stage).Distinct().SequenceEqual([
                        FileTransferStage.Encrypting, FileTransferStage.PreparingUpload, FileTransferStage.Uploading,
                        FileTransferStage.AwaitingServer]), "An upload reports stages in encryption and server confirmation order");

                    var download = new TransferProgressProbe();
                    using var output = new MemoryStream();
                    await session.DownloadAttachmentAsync(server.Personal, uploaded.Id, output, token, download);
                    Check(output.ToArray().AsSpan().SequenceEqual(bytes), "Uploaded files must download and decrypt exactly");
                    download.Check(FileTransferStage.Downloading, encrypted.Length, intermediate: true);
                    download.Check(FileTransferStage.Verifying, encrypted.Length - 49, intermediate: true);
                    download.Check(FileTransferStage.Decrypting, encrypted.Length - 49, intermediate: true);

                    var damaged = encrypted.ToArray();
                    damaged[^1] ^= 1;
                    server.Files[uploaded.Id] = damaged;
                    using var rejected = new MemoryStream();
                    var failed = new TransferProgressProbe();
                    await Reject<CryptographicException>(() => session.DownloadAttachmentAsync(server.Personal, uploaded.Id, rejected, token, failed));
                    Check(rejected.Length == 0 && failed.Reports.Any(value => value.Stage == FileTransferStage.Verifying)
                        && failed.Reports.All(value => value.Stage != FileTransferStage.Decrypting),
                        "A corrupted download never enters the decryption stage or produces plaintext");
                    server.Files[uploaded.Id] = encrypted;
                }
                finally { CryptographicOperations.ZeroMemory(fileKey); }
                await session.RemoveAttachmentAsync(server.Personal, uploaded.Id, token);
                await session.SyncAsync(token);
                Check(session.ReadAttachments(server.Personal).Count == 1 && !server.Files.ContainsKey(uploaded.Id),
                    "Attachment deletion must retain the project's other files");
            }

            await CheckInterruptedBytes(path);

            foreach (var fault in new[] { "cancel", "lock", "lock-unlock", "revoke-edit", "revoke-scope", "change-key", "upload" })
            {
                using var server = new OwnershipChecks.OwnershipServer();
                using var http = new HttpClient(server);
                using var session = server.Open(http);
                using var cancel = new CancellationTokenSource();
                server.OnAllocation = () =>
                {
                    switch (fault)
                    {
                        case "cancel": cancel.Cancel(); break;
                        case "lock": session.Lock(); break;
                        case "lock-unlock": session.Lock(); session.Unlock(server.UserKey); break;
                        case "upload": server.FailUpload = true; break;
                    }
                };
                // The allocation callback runs while the sync gate is held. Apply changed
                // snapshots before upload by a gate-queued sync, never by blocking on it.
                Task? refresh = null;
                if (fault is "revoke-edit" or "revoke-scope" or "change-key")
                    server.OnAllocation = () =>
                    {
                        if (fault == "revoke-edit") server.Source["edit"] = false;
                        if (fault == "revoke-scope") server.Source["reprompt"] = 1;
                        if (fault == "change-key")
                        {
                            var replacement = RandomNumberGenerator.GetBytes(64);
                            try { server.Source["key"] = BitwardenCrypto.EncryptMessage(replacement, server.UserKey); }
                            finally { CryptographicOperations.ZeroMemory(replacement); }
                        }
                        refresh = session.SyncAsync(token);
                    };
                await RejectUpload(() => session.AddAttachmentAsync(server.Personal, path, cancel.Token));
                if (refresh is not null) await refresh;
                Check(!server.Events.Contains("upload") && server.Source["attachments"]!.AsArray().Count == 1,
                    "An aborted upload must clean up its reservation and retain the original file: " + fault);
                Check(server.Files.Count == 1 && server.Files.ContainsKey("old-file"), "Failure must not replace existing ciphertext");
            }

            foreach (var fault in new[] { "delete-permission", "edit-permission", "hidden-secrets", "lock-unlock" })
            {
                using var server = new OwnershipChecks.OwnershipServer();
                using var http = new HttpClient(server);
                using var session = server.Open(http);
                Task? removal = null;
                server.BeforeSync = () =>
                {
                    removal = session.RemoveAttachmentAsync(server.Personal, "old-file", token);
                    if (fault == "delete-permission") server.Source["permissions"] = new JsonObject { ["delete"] = false };
                    if (fault == "edit-permission") server.Source["edit"] = false;
                    if (fault == "hidden-secrets") server.Source["viewPassword"] = false;
                    if (fault == "lock-unlock") { session.Lock(); session.Unlock(server.UserKey); }
                };
                await session.SyncAsync(token);
                await Reject<VaultInputException>(() => removal!);
                Check(server.Mutations == 0 && server.Files.ContainsKey("old-file"),
                    "A queued deletion must recheck permissions and the unlock epoch immediately before HTTP: " + fault);
            }

            using (var server = new OwnershipChecks.OwnershipServer { ReturnedAttachmentId = "old-file" })
            using (var http = new HttpClient(server))
            using (var session = server.Open(http))
            {
                var original = server.Files["old-file"].ToArray();
                await Reject<VaultInputException>(() => session.AddAttachmentAsync(server.Personal, path, token));
                Check(!server.Events.Contains("upload") && !server.Events.Contains("delete:old-file")
                    && server.Files["old-file"].AsSpan().SequenceEqual(original),
                    "An invalid allocation ID must never overwrite or delete an existing file");
            }

            using (var server = new OrganizationChecks.OrganizationServer())
            using (var http = new HttpClient(server))
            using (var session = server.Open(http))
            {
                var writes = server.Writes;
                await Reject<VaultInputException>(() => session.AddAttachmentAsync(server.ReadOnly, "missing-no-read.txt", token));
                await Reject<VaultInputException>(() => session.AddAttachmentAsync(server.Hidden, "missing-no-read.txt", token));
                foreach (var denied in new[] { server.Editable, server.ReadOnly, server.Hidden, server.Limited })
                    await Reject<VaultInputException>(() => session.RemoveAttachmentAsync(denied, "fixture-file", token));
                Check(server.Writes == writes, "Denied attachment mutations must not reach HTTP");
                session.Lock();
                await Reject<VaultInputException>(() => session.AddAttachmentAsync(server.Editable, path, token));
            }
        }
        finally
        {
            File.Delete(path);
            Directory.Delete(directory);
        }
        Console.WriteLine("PASS: attachment upload/download progress with 32/64-byte user keys; authenticated and chunked transfers; duplicate names; separate delete permissions; cancellation, lock/reunlock, access/key changes, malformed allocation IDs and failed-upload reservation cleanup.");
    }

    private static async Task CheckInterruptedBytes(string path)
    {
        using var server = new OwnershipChecks.OwnershipServer();
        using var http = new HttpClient(server);
        using var session = server.Open(http);
        using var cancellation = new CancellationTokenSource();
        var progress = new TransferProgressProbe(status =>
        {
            if (status.Stage == FileTransferStage.Uploading && status.BytesProcessed > 0)
                cancellation.Cancel();
        });
        await RejectUpload(() => session.AddAttachmentAsync(server.Personal, path, cancellation.Token, progress));
        Check(cancellation.IsCancellationRequested
            && progress.Reports.Any(status => status.Stage == FileTransferStage.Uploading && status.BytesProcessed > 0)
            && progress.Reports.All(status => status.Stage != FileTransferStage.AwaitingServer)
            && server.Files.Count == 1 && server.Source["attachments"]!.AsArray().Count == 1,
            "Cancellation while transmitting removes the reserved slot without showing server confirmation");

        using var source = new MemoryStream(new byte[70000]);
        using var output = new MemoryStream();
        var unknown = new TransferProgressProbe();
        await FileTransferStreams.CopyAsync(source, output, FileTransferStage.Downloading, null, 100000, unknown, CancellationToken.None);
        Check(output.Length == 70000 && unknown.Reports.All(value => value.TotalBytes is null)
            && unknown.Reports[^1].BytesProcessed == output.Length,
            "A chunked transfer reports bytes without inventing a total");

        source.Position = 0;
        output.SetLength(0);
        await Reject<IOException>(() => FileTransferStreams.CopyAsync(source, output, FileTransferStage.Downloading,
            80000, 100000, null, CancellationToken.None));
    }

    private static void Check(bool value, string message) { if (!value) throw new Exception(message); }
    private static async Task RejectUpload(Func<Task> action)
    {
        try { await action(); }
        catch (Exception error) when (error is VaultInputException or BitwardenException or OperationCanceledException or HttpRequestException) { return; }
        throw new Exception("An invalid upload reached successful completion");
    }
    private static async Task Reject<T>(Func<Task> action) where T : Exception
    {
        try { await action(); } catch (T) { return; }
        throw new Exception("Expected attachment operation to be rejected: " + typeof(T).Name);
    }
}
