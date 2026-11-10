using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Bytewarden.Core;

internal static class VaultCoseChecks
{
    // Synthetic fixtures produced with @bitwarden/sdk-internal 0.2.0-main.1214.
    private const string CoseKey = "pQEEAlAAESIzRFVmd4iZqrvM3e7/AzoAARF5BIQDBAUGIFggAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAB";
    private const string WrappedItem = "2.VsIwLOk+VWuNxgOz7ZXYdw==|SsoUgAchbzyZi6ljONOQuL+D2wpblrF8/otdCpUaBHgqWBLeGlQYEqQ5asZS3FlwTnPxo6masfj6LGVzhu5F2Ff5TA77b0YVg/hZU0TaH1M=|j4P9H7oIU83/weg9FppNRIydbv+IRnjM1guQO5kgCGQ=";
    private const string WrappedFile = "7.g1g+owE6AAEReQN4ImFwcGxpY2F0aW9uL3guYml0d2FyZGVuLmxlZ2FjeS1rZXkEUAARIjNEVWZ3iJmqu8zd7v+hBVgYrxCQRSjBMfBPrtczl1gN+M2umz1/lJJWWFC4PBT4AmZGGBPTYbhLMk3J/NP23BrriYiVJKYPEndvbuLticLsWhem2vyvHh5HUZ42DcIKyvCbb+RoOTl8O/M91N9H3vFxSLICG3/b91uizg==";
    private const string WrappedCose = "7.g1gcowE6AAEReQMYZQRQABEiM0RVZneImaq7zN3u/6EFWBgMi0tNXysOuQjYaP+Zs8clRT3e15J6zVBYVANrEhPEG4tMak3wRlcIXFHUxE/VnBOHXGfULmCOU3YZFHrz4NdXYyzM/OYojaYXKFWyHx6Z6ZPvQLjFHv9hBzpSTlBz1xhpzYuzJkM/i29uYmerWA==";
    private const string Name = "7.g1g/owE6AAEReQN4I2FwcGxpY2F0aW9uL3guYml0d2FyZGVuLnV0ZjgtcGFkZGVkBFAAESIzRFVmd4iZqrvM3e7/oQVYGJtaW/qbWaV6zUYOC4sSmWV66aaR8qm2ZFgwx4apkLy5HbVT7gZduc0frmejjagkUwFeSGKfi0iVJ/W5mi7UXBq3/RjmFBa/TTbE";
    private const string Username = "7.g1g/owE6AAEReQN4I2FwcGxpY2F0aW9uL3guYml0d2FyZGVuLnV0ZjgtcGFkZGVkBFAAESIzRFVmd4iZqrvM3e7/oQVYGLpkjzjpoaumgQic6AtxQ7d+CJAU2xbFxFgwSKVEUpF1ZX5bFN/688i4XmKnm4QCJ0SxYWshqooKx6UZwtrX4qfazR/Onp2z30Tk";
    private const string Password = "7.g1g/owE6AAEReQN4I2FwcGxpY2F0aW9uL3guYml0d2FyZGVuLnV0ZjgtcGFkZGVkBFAAESIzRFVmd4iZqrvM3e7/oQVYGGf3AWb/KTMJxdaCHmYnpEHr1OhNLdbtAlgw8tI+4VRZs81o2A0ZshaH9LdgwzwKGXvIlVGDw/4285AqI56j9aaBnsw+279jjQHV";
    private const string FileName = "7.g1g/owE6AAEReQN4I2FwcGxpY2F0aW9uL3guYml0d2FyZGVuLnV0ZjgtcGFkZGVkBFAAESIzRFVmd4iZqrvM3e7/oQVYGEVZAtttgl2RtaVJM7W4ZZyXMcvBgRywZ1gwtfLV1ZjMC5IWRmW70UhM2ZUQ50zDQwxx77/5c+FmEqyuF7vAc6stADqchzo1Ohnz";
    private const string FileContents = "Al8eYxOwlp+P8onTvLACbh5/DNymei/rdcr/DvFONl5jPEfgnPZEHfYWTW4Q/Euzm+XWN+uzT0jVghRbgn/ePW517UhTHPmSaBZURYikqPXP";

    public static async Task RunAsync()
    {
        VerifyC2spSubkeys();
        var legacy = Enumerable.Range(0, 64).Select(index => (byte)(255 - index)).ToArray();
        var file = Enumerable.Range(32, 64).Select(index => (byte)index).ToArray();
        var key = Convert.FromBase64String(CoseKey);
        Assert(BitwardenCrypto.UnwrapSymmetricKey(WrappedItem, legacy).SequenceEqual(key), "SDK COSE key wrapped by a legacy key");
        Assert(BitwardenCrypto.UnwrapSymmetricKey(WrappedFile, key).SequenceEqual(file), "SDK legacy file key wrapped by a COSE key");
        Assert(BitwardenCrypto.UnwrapSymmetricKey(WrappedCose, key).SequenceEqual(key), "SDK COSE key wrapped without legacy padding");
        Assert(BitwardenCrypto.DecryptText(Name, key) == "V2 测试项目", "SDK padded UTF-8 decryption");

        var updatedText = "native round-trip fixture"u8;
        var first = BitwardenCrypto.EncryptText(updatedText, key);
        var second = BitwardenCrypto.EncryptText(updatedText, key);
        Assert(first != second && first.StartsWith("7.") && BitwardenCrypto.DecryptText(first, key) == Encoding.UTF8.GetString(updatedText),
            "Text must use XAES-GCM with a fresh nonce");
        Assert(BitwardenCrypto.UnwrapSymmetricKey(BitwardenCrypto.WrapSymmetricKey(file, key), key).SequenceEqual(file),
            "Authenticated attachment-key round trip");
        Assert(BitwardenCrypto.UnwrapSymmetricKey(BitwardenCrypto.WrapSymmetricKey(key, key), key).SequenceEqual(key),
            "Authenticated COSE-key round trip");

        var wrongId = key.ToArray();
        wrongId[5] ^= 0x80;
        var wrongMaterial = key.ToArray();
        wrongMaterial[^2] ^= 0x80;
        var badPadding = key.ToArray();
        badPadding[^1] = 0;
        Reject(() => BitwardenCrypto.DecryptText(Name, wrongId), "Reject the wrong COSE key ID");
        Reject(() => BitwardenCrypto.DecryptText(Name, wrongMaterial), "Reject the wrong key material");
        Reject(() => BitwardenCrypto.DecryptText(Name, badPadding), "Reject invalid serialized-key padding");
        Reject(() => BitwardenCrypto.DecryptText(Damage(Name), key), "Reject a modified authentication tag");
        Reject(() => BitwardenCrypto.DecryptText(WrappedFile, key), "A wrapped key is never a text field");
        Reject(() => BitwardenCrypto.UnwrapSymmetricKey(Name, key), "A text field is never a wrapped key");
        Reject(() => BitwardenCrypto.UnwrapSymmetricKey("7.oA==", key), "Reject malformed COSE structure");
        // The SDK serializes key operations in numeric order.
        byte[] blockedKey = [.. key.AsSpan(0, 28), 0x83, .. key.AsSpan(30)];
        Assert(BitwardenCrypto.DecryptText(Name, blockedKey) == "V2 测试项目", "A decrypt-only use remains permitted");
        Reject(() => BitwardenCrypto.EncryptText("forbidden"u8, blockedKey), "Reject encryption without its key operation");

        using var server = new MixedVault();
        using var http = new HttpClient(server);
        var client = new BitwardenClient(http);
        var account = new AccountProfile(Guid.NewGuid(), MixedVault.Email, AccountServer.SelfHosted, "https://mixed.invalid");
        var snapshot = await client.FetchVaultAsync(account, "synthetic-token", CancellationToken.None);
        using var session = new VaultSession(client, account, "synthetic-token", null, snapshot, legacy.ToArray(), "synthetic-master-envelope");
        var vault = session.ReadItems();
        var item = vault.Items.Single();
        Assert(vault.Unavailable == 1 && item.Name == "V2 测试项目" && item.UserName == "sdk-fixture",
            "Mixed-format sync lists the valid project and excludes the tampered one");
        Assert(session.ReadItemSecret(item.Id, item.Modified, "password") == "synthetic credential", "Read a protected field in its normal entry point");
        Assert(session.ReadAttachments(item.Id).Single().Name == "synthetic-v2.txt", "Read the SDK-encrypted attachment name");
        using var attachment = new MemoryStream();
        await session.DownloadAttachmentAsync(item.Id, "fixture1", attachment, CancellationToken.None);
        Assert(Encoding.UTF8.GetString(attachment.ToArray()) == "Synthetic attachment contents",
            "Download and authenticate official attachment data using its COSE-wrapped key");
        var draft = session.ReadEditDraft(item.Id)!;
        var edited = new Dictionary<string, string>(draft.Fields)
        { ["name"] = "Saved mixed project", ["password"] = "updated fixture credential" };
        await session.UpdateItemAsync(draft with { Fields = edited }, CancellationToken.None);
        var written = server.Written!;
        Assert((string?)written["key"] == WrappedItem && ((string)written["name"]!).StartsWith("7.")
            && ((string)written["login"]!["password"]!).StartsWith("7.")
            && !written.ToJsonString().Contains("updated fixture credential"), "Editing must preserve the original item key and keep fields encrypted");
        await session.SyncAsync(CancellationToken.None);
        var saved = session.ReadItems().Items.Single();
        Assert(saved.Name == "Saved mixed project"
            && session.ReadItemSecret(saved.Id, saved.Modified, "password") == "updated fixture credential"
            && session.ReadAttachments(saved.Id).Single().Name == "synthetic-v2.txt", "Mixed-format updates survive sync");
        Console.WriteLine("PASS: C2SP XAES subkeys, official SDK COSE vectors, authenticated key wrapping, mixed-format sync, reads and edits.");
    }

    private static void VerifyC2spSubkeys()
    {
        var expected = new[]
        {
            (1, "C8612C9ED53FE43E8E005B828A1631A0BBCB6AB2F46514EC4F439FCFD0FA969B"),
            (3, "E9C621D4CDD9B11B00A6427AD7E559AEEDD66B3857646677748F8CA796CB3FD8"),
        };
        var subkey = new byte[32];
        foreach (var (seed, hex) in expected)
        {
            BitwardenCoseCrypto.DeriveSubkey(Enumerable.Repeat((byte)seed, 32).ToArray(), "ABCDEFGHIJKLMNOPQRSTUVWX"u8, subkey);
            Assert(Convert.ToHexString(subkey) == hex, "C2SP XAES subkey known-answer test");
        }
    }

    private static string Damage(string value)
    {
        var bytes = Convert.FromBase64String(value[2..]);
        bytes[^1] ^= 1;
        return "7." + Convert.ToBase64String(bytes);
    }

    private static void Reject(Action action, string message)
    {
        try { action(); }
        catch (System.Security.Cryptography.CryptographicException) { return; }
        throw new InvalidOperationException(message);
    }

    private static void Assert(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    private sealed class MixedVault : HttpMessageHandler
    {
        public const string Email = "cose-fixture@example.invalid";
        private static readonly Guid User = Guid.NewGuid();
        private readonly Guid _item = Guid.NewGuid();
        public JsonObject? Written { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellation)
        {
            if (request.RequestUri?.Host != "mixed.invalid") throw new InvalidOperationException("Expected synthetic host");
            if (request.Method == HttpMethod.Get && request.RequestUri.AbsolutePath.EndsWith($"/ciphers/{_item}/attachment/fixture1"))
                return new(HttpStatusCode.OK) { Content = new StringContent("""{"id":"fixture1","url":"https://mixed.invalid/fixture-file"}""",
                    Encoding.UTF8, "application/json") };
            if (request.Method == HttpMethod.Get && request.RequestUri.AbsolutePath == "/fixture-file")
                return new(HttpStatusCode.OK) { Content = new ByteArrayContent(Convert.FromBase64String(FileContents)) };
            if (request.Method == HttpMethod.Put && request.RequestUri.AbsolutePath.EndsWith($"/ciphers/{_item}"))
            {
                Written = JsonNode.Parse(await request.Content!.ReadAsStringAsync(cancellation))!.AsObject();
                return new(HttpStatusCode.NoContent);
            }
            if (request.Method != HttpMethod.Get || !request.RequestUri.AbsolutePath.EndsWith("/sync"))
                throw new InvalidOperationException("Unexpected fixture request");
            var item = new JsonObject
            {
                ["id"] = _item, ["type"] = 1, ["key"] = WrappedItem, ["name"] = Name,
                ["revisionDate"] = "2026-11-10T00:00:00Z",
                ["login"] = new JsonObject { ["username"] = Username, ["password"] = Password },
                ["attachments"] = new JsonArray(new JsonObject { ["id"] = "fixture1", ["fileName"] = FileName, ["key"] = WrappedFile }),
            };
            if (Written is not null)
                foreach (var (field, value) in Written) item[field] = value?.DeepClone();
            var bad = item.DeepClone().AsObject();
            bad["id"] = Guid.NewGuid();
            bad["name"] = Damage(Name);
            var body = new JsonObject
            {
                ["profile"] = new JsonObject { ["id"] = User, ["email"] = Email },
                ["ciphers"] = new JsonArray(item, bad),
            };
            return new(HttpStatusCode.OK) { Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json") };
        }
    }
}
