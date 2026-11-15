using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Bytewarden.Core;

internal static partial class V2SignInChecks
{
    private const string MigratedAttachmentName = "legacy-v2-fixture.txt";
    private const string VerifiedUri = "https://verified-migration.invalid";
    private const string RejectedUri = "https://bad-checksum.invalid";

    private static async Task VerifyMigrationsAsync(VaultSession session, V2Server server)
    {
        var cancellation = CancellationToken.None;
        var vaultKey = session.ExportUnlockKey()!;
        var initial = new JsonArray();
        var ids = new List<Guid>();
        try
        {
            for (var type = 1; type <= 8; type++)
            {
                var key = type == 1 ? null : RandomNumberGenerator.GetBytes(64);
                try
                {
                    var cipher = LegacyCipher(type, key ?? vaultKey);
                    if (key is not null) cipher["key"] = BitwardenCrypto.WrapSymmetricKey(key, vaultKey);
                    ids.Add(Guid.Parse(cipher["id"]!.GetValue<string>()));
                    server.MigrationItems.Add(cipher);
                }
                finally { if (key is not null) CryptographicOperations.ZeroMemory(key); }
            }

            var corrupt = LegacyCipher(1, vaultKey);
            var corruptId = Guid.Parse(corrupt["id"]!.GetValue<string>());
            corrupt["passwordHistory"]![0]!["lastUsedDate"] = "unrecognized date";
            server.MigrationItems.Add(corrupt);
            var unauthenticatedKey = RandomNumberGenerator.GetBytes(32);
            var unauthenticated = LegacyCipher(3, unauthenticatedKey);
            unauthenticated["key"] = BitwardenCrypto.WrapSymmetricKey(unauthenticatedKey, vaultKey);
            CryptographicOperations.ZeroMemory(unauthenticatedKey);
            var unauthenticatedId = Guid.Parse(unauthenticated["id"]!.GetValue<string>());
            server.MigrationItems.Add(unauthenticated);
            await session.SyncAsync(cancellation);
            Assert(session.ReadEditDraft(unauthenticatedId) is null
                && !session.ReadItems().Items.Single(item => item.Id == unauthenticatedId).CanEditAttachments,
                "Unauthenticated CBC fields remain read-only on a V2 account");
            var unauthenticatedDraft = VaultSession.NewDraft(3) with
            {
                Id = unauthenticatedId, Revision = "2026-11-10T00:00:00Z",
                Fields = new Dictionary<string, string> { ["name"] = "Must remain unchanged" },
            };
            await ExpectInput(() => session.UpdateItemAsync(unauthenticatedDraft, cancellation));
            Assert(!server.Payloads.ContainsKey(unauthenticatedId), "Unauthenticated fields must never become a trusted blob");
            await ExpectInput(() => session.UpdateItemAsync(session.ReadEditDraft(corruptId)!, cancellation));
            Assert(!server.Payloads.ContainsKey(corruptId), "Malformed legacy data prevents any migration write");

            var login = ids[0];
            var legacy = session.ReadEditDraft(login)!;
            var listed = session.ReadItems().Items.Single(item => item.Id == login);
            Assert(listed is { Editable: true, CanEditAttachments: true, CanLoadWebsiteIcon: true }
                && listed.Website == VerifiedUri && legacy.Websites!.Single().Address == VerifiedUri,
                "Only verified URLs are shown and a field-based V2 item can be edited");

            var cloneId = await session.CreateItemWithIdAsync(legacy with
            {
                Id = Guid.Empty, CloneSource = login,
                Fields = new Dictionary<string, string>(legacy.Fields) { ["name"] = "Cloned legacy V2 login" },
            }, cancellation);
            await session.SyncAsync(cancellation);
            Assert(session.ReadItemDetails(cloneId)!.Passkeys.Count == 0 && session.ReadAttachments(cloneId).Count == 0,
                "Cloning a legacy V2 item produces a new blob without copying bound passkeys or attachments");

            var directory = Path.Combine(Path.GetTempPath(), "bytewarden-v2-migration-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(directory);
            var file = Path.Combine(directory, MigratedAttachmentName);
            string attachmentId;
            try
            {
                await File.WriteAllBytesAsync(file, "legacy attachment stays the same"u8.ToArray(), cancellation);
                await session.AddAttachmentAsync(login, file, cancellation);
                await session.SyncAsync(cancellation);
                attachmentId = session.ReadAttachments(login).Single(attachment => attachment.Name == MigratedAttachmentName).Id;
            }
            finally
            {
                File.Delete(file);
                Directory.Delete(directory);
            }

            foreach (var id in ids) initial.Add(server.Cipher(id).DeepClone());
            var originalAttachment = initial[0]!["attachments"]!.AsArray().Single()!.AsObject();
            legacy = session.ReadEditDraft(login)!;
            foreach (var id in ids)
            {
                var draft = session.ReadEditDraft(id)!;
                var edits = new Dictionary<string, string>(draft.Fields) { ["name"] = "Migrated V2 type " + draft.Type };
                if (draft.Type == 1) edits["password"] = "fixture password after migration";
                await session.UpdateItemAsync(draft with { Fields = edits }, cancellation);
                var payload = server.Payloads[id];
                Assert(payload["data"] is JsonValue && payload["name"] is null && payload["login"] is null
                    && payload["lastKnownRevisionDate"]?.GetValue<string>() == draft.Revision
                    && payload["encryptedByKeyId"]?.GetValue<string>() == V2Server.KeyId,
                    "Migration writes only the opaque blob and authenticated item metadata with a revision guard");
            }
            await session.SyncAsync(cancellation);

            var migrated = new JsonArray(ids.Select(id => server.Cipher(id).DeepClone()).ToArray());
            foreach (var id in ids)
            {
                var before = initial.OfType<JsonObject>().Single(item => item["id"]!.GetValue<string>() == id.ToString());
                var after = server.Cipher(id);
                var details = session.ReadEditDraft(id)!;
                Assert(details.Fields["notes"] == "legacy note " + details.Type, "Migration preserves notes for every item type");
                Assert(details.Type == 1
                    ? after["key"]?.GetValue<string>() != before["key"]?.GetValue<string>()
                    : after["key"]?.GetValue<string>() == before["key"]?.GetValue<string>(),
                    "A dedicated authenticated item key is minted only when missing");
            }

            var history = session.ReadPasswordHistory(login);
            Assert(history.Select(item => item.Password).SequenceEqual(["legacy current password", "legacy earlier password"]),
                "Saving preserves existing history and records the password changed during migration");
            var migratedLogin = session.ReadEditDraft(login)!;
            Assert(migratedLogin.Websites is [var website] && website.Address == VerifiedUri && website.Match == 3
                && migratedLogin.Passkeys!.Single().RelyingParty == "Legacy passkey" && migratedLogin.CustomFields!.Count == 2,
                "Migration preserves authenticated URI match rules, passkeys and custom fields");
            var attachment = migrated[0]!["attachments"]!.AsArray().Single()!.AsObject();
            Assert(attachment["fileName"]?.GetValue<string>() != originalAttachment["fileName"]?.GetValue<string>()
                && attachment["key"]?.GetValue<string>() != originalAttachment["key"]?.GetValue<string>(),
                "Existing attachment metadata is re-encrypted when the cipher receives a dedicated key");
            using var downloaded = new MemoryStream();
            await session.DownloadAttachmentAsync(login, attachmentId, downloaded, cancellation);
            Assert(Encoding.UTF8.GetString(downloaded.ToArray()) == "legacy attachment stays the same",
                "The original encrypted attachment still opens without re-uploading the file");
            await ExpectInput(() => session.UpdateItemAsync(legacy, cancellation));

            if (Environment.GetEnvironmentVariable("BYTEWARDEN_V2_MIGRATION_FIXTURE") is { Length: > 0 } output)
                await File.WriteAllTextAsync(output, new JsonObject
                {
                    ["legacy"] = initial,
                    ["migrated"] = migrated,
                    ["attachmentId"] = attachmentId,
                    ["attachmentBytes"] = Convert.ToBase64String(server.Uploads[attachmentId]),
                }.ToJsonString(), cancellation);

            Console.WriteLine("PASS: V2 field-to-blob migration for all eight item types, legacy clone, history, URIs, passkeys, attachment key rewrapping, and stale/corrupt data rejection.");
        }
        finally { CryptographicOperations.ZeroMemory(vaultKey); }
    }

    private static JsonObject LegacyCipher(int type, byte[] key)
    {
        string Encrypt(string value) => BitwardenCrypto.EncryptText(Encoding.UTF8.GetBytes(value), key);
        var (section, data) = type switch
        {
            1 => ("login", LegacyLogin(key)),
            2 => ("secureNote", new JsonObject { ["type"] = 0 }),
            3 => ("card", new JsonObject { ["cardholderName"] = Encrypt("Legacy card owner"), ["brand"] = Encrypt("Visa") }),
            4 => ("identity", new JsonObject { ["firstName"] = Encrypt("Legacy identity") }),
            5 => ("sshKey", new JsonObject { ["privateKey"] = Encrypt("fixture ssh private"), ["publicKey"] = Encrypt("fixture ssh public"),
                ["fingerprint"] = Encrypt("fixture fingerprint") }),
            6 => ("bankAccount", new JsonObject { ["bankName"] = Encrypt("Legacy bank"), ["accountNumber"] = Encrypt("00012345") }),
            7 => ("driversLicense", new JsonObject { ["licenseNumber"] = Encrypt("legacy license"), ["dateOfBirth"] = Encrypt("1990-02-01") }),
            8 => ("passport", new JsonObject { ["passportNumber"] = Encrypt("legacy passport"), ["expirationDate"] = Encrypt("2030-02-01") }),
            _ => throw new InvalidOperationException(),
        };
        return new JsonObject
        {
            ["id"] = Guid.NewGuid().ToString(), ["type"] = type, ["name"] = Encrypt("Legacy V2 type " + type), ["notes"] = Encrypt("legacy note " + type),
            [section] = data, ["edit"] = true, ["viewPassword"] = true, ["organizationUseTotp"] = true, ["favorite"] = false, ["reprompt"] = 0,
            ["creationDate"] = "2026-11-01T00:00:00Z", ["revisionDate"] = "2026-11-10T00:00:00Z", ["collectionIds"] = new JsonArray(),
            ["fields"] = type == 1 ? new JsonArray(
                new JsonObject { ["name"] = Encrypt("legacy hidden"), ["value"] = Encrypt("fixture hidden value"), ["type"] = 1 },
                new JsonObject { ["name"] = Encrypt("legacy linked"), ["type"] = 3, ["linkedId"] = 100 }) : null,
            ["passwordHistory"] = type == 1 ? new JsonArray(new JsonObject
            {
                ["password"] = Encrypt("legacy earlier password"), ["lastUsedDate"] = "2026-11-02T00:00:00Z",
            }) : null,
        };
    }

    private static JsonObject LegacyLogin(byte[] key)
    {
        string Encrypt(string value) => BitwardenCrypto.EncryptText(Encoding.UTF8.GetBytes(value), key);
        return new JsonObject
        {
            ["username"] = Encrypt("legacy user"), ["password"] = Encrypt("legacy current password"),
            ["passwordRevisionDate"] = "2026-11-02T00:00:00Z", ["autofillOnPageLoad"] = true, ["httpAuthenticationEnabled"] = true,
            ["uris"] = new JsonArray(
                new JsonObject { ["uri"] = Encrypt(RejectedUri), ["match"] = 2, ["uriChecksum"] = Encrypt("invalid checksum") },
                new JsonObject { ["uri"] = Encrypt(VerifiedUri), ["match"] = 3,
                    ["uriChecksum"] = Encrypt(Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(VerifiedUri)))) }),
            ["fido2Credentials"] = new JsonArray(new JsonObject
            {
                ["credentialId"] = Encrypt("legacy-passkey-id"), ["keyType"] = Encrypt("public-key"), ["keyAlgorithm"] = Encrypt("ECDSA"),
                ["keyCurve"] = Encrypt("P-256"), ["keyValue"] = Encrypt("fixture passkey secret"), ["rpId"] = Encrypt("verified-migration.invalid"),
                ["rpName"] = Encrypt("Legacy passkey"), ["userName"] = Encrypt("legacy user"), ["userHandle"] = Encrypt("legacy handle"),
                ["counter"] = Encrypt("4294967297"), ["discoverable"] = Encrypt("true"), ["creationDate"] = "2026-11-01T00:00:00Z",
            }),
        };
    }
}
