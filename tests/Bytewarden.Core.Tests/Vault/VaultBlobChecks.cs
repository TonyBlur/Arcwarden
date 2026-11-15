using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Bytewarden.Core;

internal static class VaultBlobChecks
{
    // Recorded by Bitwarden's pinned sealed-blob tests with the old XChaCha20-Poly1305 CEK.
    private const string OldKey = "z27dMz/RK4wboY/Ako0YVFr9jaiSjgQQyGkTZ4LIuNrOXyeDAjeD41qbhVKl0OSjP3QuN9xmAJQE8+V5/Tl7ig==";
    private const string OldBlob = """{"format_version":1,"wrapped_cek":"2.LQJf2BbznXX+NelBY4pSJg==|txMmjZEOhSMA7Jrm+rZt1LDfA6s3G2QU5Z8MqO4nG9s2ZXuzSLU/iYOUXD8xw+eHVSu7IUHu1LsCm4SLf+ZhkX5QIo4hJT3DHSbgu6VPUC0=|yuU/EWQWyihf2Yh9lQ1NP+zTROEpnXoRS//GfxDgC4k=","envelope":"g1hLpQE6AAERbwN4I2FwcGxpY2F0aW9uL3guYml0d2FyZGVuLmNib3ItcGFkZGVkBFBoHnjLne8MPV72YPXuskd6OgABOIECOgABOIABoQVYGA00vxb7gF7Y3SUyoCMy34C1HrB3fSY3jVhxZXQmmotGEIwwRlG+SpTcyTl5m4lUnozWrjAYfWitl1+cz457Wq3iDW/MvrHE7c1g38QJxY6t1yhQL0dQy9DyDXQDiWGPtYzic2Ay+GtrlIERN37wOdhQ1HZDeoobHL+aKomvPTems/Ta2SqWC9HfE38="}""";

    public static async Task RunAsync()
    {
        using var stream = typeof(VaultBlobChecks).Assembly.GetManifestResourceStream(
            "Bytewarden.Core.Tests.Fixtures.v2-cipher-blobs.json")!;
        using var document = JsonDocument.Parse(stream);
        var v2Key = Convert.FromBase64String(document.RootElement.Text("userKey")!);
        var legacyKey = Convert.FromBase64String(document.RootElement.Text("legacyKey")!);
        var encryptedItems = new JsonArray();
        foreach (var fixture in document.RootElement.Array("items"))
        {
            var cipher = fixture.Object("cipher");
            var itemKey = BitwardenCrypto.UnwrapSymmetricKey(cipher.Text("key")!, v2Key);
            try
            {
                using var blob = BitwardenCipherBlob.Open(cipher.Text("data")!, itemKey, fixture.Text("typeName")!);
                Assert(blob.Content.Text("name") == $"V2 fixture {fixture.Text("typeName")}", "Official V2 blob content");
            }
            finally { CryptographicOperations.ZeroMemory(itemKey); }

            var rewrapped = JsonNode.Parse(cipher.GetRawText())!.AsObject();
            rewrapped["key"] = fixture.Text("legacyWrappedKey");
            encryptedItems.Add(rewrapped);
        }

        using (var older = BitwardenCipherBlob.Open(OldBlob, Convert.FromBase64String(OldKey), "secureNote"))
            Assert(older.Content.Text("name") == "Test Cipher" && older.Content.Text("notes") == "Some notes",
                "Historical SDK XChaCha20-Poly1305 sample");

        var first = encryptedItems[0]!.AsObject();
        first["name"] = BitwardenCrypto.EncryptMessage("Stale legacy name"u8, legacyKey);
        var corrupt = NewVariant(first);
        var envelope = JsonNode.Parse(corrupt["data"]!.GetValue<string>())!.AsObject();
        var bytes = Convert.FromBase64String(envelope["envelope"]!.GetValue<string>());
        bytes[^1] ^= 1;
        envelope["envelope"] = Convert.ToBase64String(bytes);
        corrupt["data"] = envelope.ToJsonString();
        var wrongType = NewVariant(first);
        wrongType["type"] = 2;
        var gated = NewVariant(first);
        gated["reprompt"] = 1;
        var restricted = NewVariant(first);
        restricted["partialData"] = "{}";
        encryptedItems.Add(corrupt);
        encryptedItems.Add(wrongType);
        encryptedItems.Add(gated);
        encryptedItems.Add(restricted);
        var legacyId = Guid.NewGuid();
        encryptedItems.Add(new JsonObject
        {
            ["id"] = legacyId,
            ["type"] = 2,
            ["name"] = BitwardenCrypto.EncryptMessage("Legacy secure note"u8, legacyKey),
            ["notes"] = BitwardenCrypto.EncryptMessage("Legacy content"u8, legacyKey),
        });
        using var server = new BlobServer(encryptedItems);
        using var http = new HttpClient(server);
        var account = new AccountProfile(Guid.NewGuid(), BlobServer.Email, AccountServer.SelfHosted, "https://blob-fixture.invalid");
        var client = new BitwardenClient(http);
        var snapshot = await client.FetchVaultAsync(account, "fixture-token", CancellationToken.None);
        using var session = new VaultSession(client, account, "fixture-token", null, snapshot, legacyKey, "fixture-wrapped-key");

        var listed = session.ReadItems();
        Assert(listed.Items.Count == 10 && listed.Unavailable == 3, "Corrupt, mismatched and restricted blobs must stay unavailable");
        Assert(listed.Items.Where(item => item.Id != legacyId).All(item => item.CanRead && !item.Editable), "Blob content must never use the legacy editor");
        var login = listed.Items.Single(item => item.Type == 1 && !item.RequiresMasterPassword);
        Assert(login.Name == "V2 fixture login" && login.UserName == "fixture"
            && login.Website == "https://example.invalid" && login.CanCopyPassword && login.HasTotp && login.HasPasswordHistory,
            "List fields must come from authenticated blob content");
        var details = session.ReadItemDetails(login.Id)!;
        Assert(details.Fields["password"] == "••••••••" && details.CustomFields[1].Value == "••••••••"
            && details.Websites.Single().Match == 0 && details.Passkeys.Single().RelyingParty == "Fixture Relying Party",
            "Details, custom fields, websites and passkey metadata");
        Assert(session.ReadPassword(login.Id) == "synthetic-not-a-secret"
            && session.ReadItemSecret(login.Id, login.Modified, "password") == "synthetic-not-a-secret"
            && session.ReadItemSecret(login.Id, login.Modified, "", 1) == "synthetic hidden value"
            && session.ReadItemSecret(login.Id, DateTimeOffset.UtcNow, "password") is null,
            "Scoped secret reads and revision guard");
        Assert(session.ReadTotp(login.Id, DateTimeOffset.UnixEpoch) is not null
            && session.ReadPasswordHistory(login.Id).Single().Password == "old fixture password", "TOTP and password history");
        Assert(session.ReadEditDraft(login.Id) is null, "Legacy draft rejected even if a legacy name is present");

        var ssh = listed.Items.Single(item => item.Type == 5);
        Assert(session.ReadItemCopyValue(ssh.Id, ssh.Modified, "keyFingerprint") == "synthetic fingerprint"
            && session.ReadItemCopyValue(ssh.Id, ssh.Modified, "privateKey") == "synthetic key", "SSH key field mapping");
        Assert(session.ReadEditDraft(legacyId)?.Fields["notes"] == "Legacy content",
            "A field-encrypted item in the same sync remains editable");
        var note = listed.Items.Single(item => item.Type == 2 && item.Id != legacyId);
        Assert(session.ReadItemCopyValue(note.Id, note.Modified, "notes") == "Synthetic vault data", "Secure note quick copy");
        var fields = new (int Type, string Property, string Value)[]
        {
            (3, "brand", "Visa"), (4, "firstName", "Synthetic"), (6, "bankName", "Fixture Bank"),
            (7, "licenseNumber", "synthetic-license"), (8, "passportNumber", "synthetic-passport"),
        };
        foreach (var (type, property, expected) in fields)
        {
            var item = listed.Items.Single(item => item.Type == type);
            var value = VaultSession.IsSensitiveField(property)
                ? session.ReadItemSecret(item.Id, item.Modified, property)
                : session.ReadItemDetails(item.Id)?.Fields.GetValueOrDefault(property);
            Assert(value == expected, $"Details read field {property} for item type {type}");
        }
        var protectedItem = listed.Items.Single(item => item.RequiresMasterPassword);
        Assert(session.ReadItemDetails(protectedItem.Id) is null && session.ReadPassword(protectedItem.Id) is null
            && session.ReadPasswordHistory(protectedItem.Id).Count == 0, "Master password re-prompt covers blob reads");
        session.Lock();
        Assert(session.ReadItemDetails(login.Id) is null && session.ReadPassword(login.Id) is null,
            "Blob values inaccessible after vault lock");
        Console.WriteLine("PASS: eight official whole-item ciphertexts, mixed vault sync and reads, legacy XChaCha20-Poly1305, permissions, tamper rejection, and lock.");
    }

    private static JsonObject NewVariant(JsonObject source)
    {
        var result = source.DeepClone().AsObject();
        result["id"] = Guid.NewGuid();
        return result;
    }

    private static void Assert(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    private sealed class BlobServer(JsonArray ciphers) : HttpMessageHandler
    {
        public const string Email = "whole-item-fixture@example.invalid";

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellation)
        {
            if (request.RequestUri?.Host != "blob-fixture.invalid"
                || request.Method != HttpMethod.Get || !request.RequestUri.AbsolutePath.EndsWith("/sync"))
                throw new InvalidOperationException("Unexpected fixture request");
            var body = new JsonObject
            {
                ["profile"] = new JsonObject { ["id"] = Guid.NewGuid(), ["email"] = Email },
                ["ciphers"] = ciphers.DeepClone(),
            };
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json"),
            });
        }
    }
}
