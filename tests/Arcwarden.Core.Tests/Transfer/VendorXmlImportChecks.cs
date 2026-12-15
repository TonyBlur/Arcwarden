using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Arcwarden.Core;

internal static class VendorXmlImportChecks
{
    internal const string SafeInCloud = """
         <?xml version="1.0" encoding="UTF-8"?>
         <database>
           <card title="Template" template="true"/>
           <card title="Discarded" deleted="true"><field type="password">skip-fixture</field></card>
           <card title="门户 &amp; Portal" star="true">
             <field name="Recovery" type="secret"> recovery fixture </field>
             <field name="Password" type="password"> primary fixture </field>
             <field name="Username" type="login">safe-user</field>
             <field name="Site" type="website">https://first.invalid/
         https://second.invalid/</field>
             <field name="Code" type="one_time_password">JBSWY3DPEHPK3PXP</field>
             <field name="Alternate code" type="one_time_password">unsupported seed</field>
             <field name="PIN" type="pin">0007</field>
             <notes>base &amp; note</notes><field type="notes">extra note</field>
           </card>
           <card title="Fixture card"><field autofill="cc-number">4111111111111111</field>
             <field autofill="cc-name">Fixture Person</field><field autofill="cc-exp">03 / 29</field>
             <field autofill="cc-csc">012</field><field name="Other PIN" type="pin">0042</field>
           </card>
           <card type="note" title="Fixture note"><notes>note text</notes><field name="Secret" type="secret">masked note field</field></card>
         </database>
         """;

    internal const string StickyPassword = """
        <?xml version="1.0" encoding="UTF-8"?>
        <root><Database>
          <Logins>
            <Login ID="primary" Name="sticky-user" Password=" outer spaces &amp; fixtures "/>
            <Login ID="other" Name="unlinked" Password="unlinked-fixture"/>
          </Logins>
          <Groups><Group ID="work" Name="工作" ParentID="0"/><Group ID="clients" Name="Clients" ParentID="work"/></Groups>
          <Accounts>
            <Account Name="Portal" Link="https://portal.invalid/" Comments="first/nsecond" ParentID="clients">
              <LoginLinks><Login SourceLoginID="primary"/><Login SourceLoginID="primary"/></LoginLinks>
            </Account>
            <Account Name="Second portal" Link="https://second.invalid/" ParentID="work">
              <LoginLinks><Login SourceLoginID="primary"/></LoginLinks>
            </Account>
          </Accounts>
        </Database></root>
        """;

    internal static async Task RunAsync()
    {
        var key = RandomNumberGenerator.GetBytes(64);
        try
        {
            using var server = new ImportEndpoint();
            using var http = new HttpClient(server);
            var account = new AccountProfile(Guid.NewGuid(), "fixture@example.invalid", AccountServer.SelfHosted, "https://xml-import.invalid");
            var destination = Guid.NewGuid();
            var body = JsonSerializer.SerializeToElement(new
            {
                folders = new[] { new { id = destination, name = BitwardenCrypto.EncryptText("Destination"u8, key) } },
                ciphers = Array.Empty<object>(),
            });
            using var vault = new VaultSession(new BitwardenClient(http), account, "fixture-token", null,
                new VaultSnapshot(Guid.NewGuid(), body), key.ToArray(), "fixture-envelope");

            Task<int> Import(string xml, VaultImportFormat format, CancellationToken token = default) =>
                vault.ImportBackupAsync(Encoding.UTF8.GetBytes(xml), format, null, destination, token);

            Require(await Import("\uFEFF \r\n" + SafeInCloud, VaultImportFormat.SafeInCloudXml) == 3,
                "SafeInCloud imports active cards only, even with whitespace before the declaration.");
            var safePayload = server.Payload!;
            var login = safePayload["ciphers"]![0]!;
            var card = safePayload["ciphers"]![1]!;
            var note = safePayload["ciphers"]![2]!;
            Require(Value(login, login["name"]) == "门户 & Portal" && login["favorite"]!.GetValue<bool>()
                && Value(login, login["login"]!["username"]) == "safe-user"
                && Value(login, login["login"]!["password"]) == " primary fixture "
                && Value(login, login["login"]!["totp"]) == "JBSWY3DPEHPK3PXP"
                && login["login"]!["uris"]!.AsArray().Select(uri => Value(login, uri!["uri"]))
                    .SequenceEqual(["https://first.invalid/", "https://second.invalid/"])
                && Value(login, login["notes"]) == "base & note\nextra note", "SafeInCloud login fields survive encrypted upload.");
            Require(Field(login, "Recovery") == (" recovery fixture ", 1) && Field(login, "PIN") == ("0007", 1)
                && Field(login, "Alternate code") == ("unsupported seed", 1), "Additional SafeInCloud secrets remain hidden.");
            Require(card["type"]!.GetValue<int>() == 3 && Value(card, card["card"]!["brand"]) == "Visa"
                && Value(card, card["card"]!["number"]) == "4111111111111111"
                && Value(card, card["card"]!["cardholderName"]) == "Fixture Person"
                && Value(card, card["card"]!["expMonth"]) == "3" && Value(card, card["card"]!["expYear"]) == "2029"
                && Value(card, card["card"]!["code"]) == "012" && Field(card, "Other PIN") == ("0042", 1),
                "SafeInCloud card details survive encrypted upload.");
            Require(note["type"]!.GetValue<int>() == 2 && Value(note, note["notes"]) == "note text"
                && Field(note, "Secret") == ("masked note field", 1), "SafeInCloud notes retain masked fields.");
            AssertEncrypted(safePayload, "primary fixture", "4111111111111111", "masked note field", "JBSWY3DPEHPK3PXP");

            var localized = SafeInCloud.Replace("encoding=\"UTF-8\"", "encoding=\"UTF-16\"", StringComparison.Ordinal)
                .Replace("name=\"Password\"", "name=\"密码\"", StringComparison.Ordinal);
            var utf16 = Encoding.Unicode.GetPreamble().Concat(Encoding.Unicode.GetBytes(localized)).ToArray();
            Require(await vault.ImportBackupAsync(utf16, VaultImportFormat.SafeInCloudXml, null, destination, default) == 3,
                "SafeInCloud XML encoded as UTF-16 is accepted.");
            var localizedLogin = server.Payload!["ciphers"]![0]!;
            Require(Value(localizedLogin, localizedLogin["login"]!["password"]) == " primary fixture "
                && Field(localizedLogin, "密码") == (" primary fixture ", 1), "The typed password takes priority and retains its localized field name.");

            Require(await Import(StickyPassword, VaultImportFormat.StickyPasswordXml) == 3,
                "Sticky Password preserves the distinct account links and the orphan login.");
            var stickyPayload = server.Payload!;
            var first = stickyPayload["ciphers"]![0]!;
            var second = stickyPayload["ciphers"]![1]!;
            var unlinked = stickyPayload["ciphers"]![2]!;
            Require(Value(first, first["login"]!["username"]) == "sticky-user"
                && Value(first, first["login"]!["password"]) == " outer spaces & fixtures "
                && Value(first, first["notes"]) == "first\nsecond"
                && Value(first, first["login"]!["uris"]![0]!["uri"]) == "https://portal.invalid/"
                && Value(second, second["login"]!["uris"]![0]!["uri"]) == "https://second.invalid/"
                && Value(unlinked, unlinked["name"]) == "unlinked", "Sticky Password account links, comments and orphan fields survive.");
            var folders = stickyPayload["folders"]!.AsArray()
                .Select(folder => BitwardenCrypto.DecryptText(folder!["name"]!.ToString(), key)).ToArray();
            Require(folders.SequenceEqual(["Destination", "Destination/工作/Clients", "Destination/工作"])
                && stickyPayload["folderRelationships"]!.AsArray().Select(link => link!["value"]!.GetValue<int>()).SequenceEqual([1, 2, 0]),
                "Sticky Password group paths are nested under the selected destination folder.");
            AssertEncrypted(stickyPayload, "outer spaces", "unlinked-fixture", "Clients");

            foreach (var (format, xml) in new[]
            {
                (VaultImportFormat.SafeInCloudXml, "<!DOCTYPE database [<!ENTITY entry 'fixture'>]><database><card title='&entry;'/></database>"),
                (VaultImportFormat.SafeInCloudXml, "<database><card template='true'/></database>"),
                (VaultImportFormat.StickyPasswordXml, SafeInCloud),
                (VaultImportFormat.StickyPasswordXml, StickyPassword.Replace("ParentID=\"0\"", "ParentID=\"clients\"", StringComparison.Ordinal)),
                (VaultImportFormat.StickyPasswordXml, StickyPassword.Replace("SourceLoginID=\"primary\"", "SourceLoginID=\"missing\"", StringComparison.Ordinal)),
            })
            {
                try { await Import(xml, format); throw new InvalidOperationException("Invalid XML was accepted."); }
                catch (VaultInputException) { }
            }
            using var stop = new CancellationTokenSource();
            stop.Cancel();
            try { await Import(SafeInCloud, VaultImportFormat.SafeInCloudXml, stop.Token); throw new InvalidOperationException("Canceled XML was accepted."); }
            catch (OperationCanceledException) { }
            Require(server.Requests == 3, "Malformed and canceled imports do not upload partial data.");

            string Value(JsonNode item, JsonNode? field)
            {
                var itemKey = BitwardenCrypto.UnwrapSymmetricKey(item["key"]!.ToString(), key);
                try { return BitwardenCrypto.DecryptText(field?.ToString(), itemKey) ?? ""; }
                finally { CryptographicOperations.ZeroMemory(itemKey); }
            }

            (string Value, int Type) Field(JsonNode item, string name)
            {
                var field = item["fields"]!.AsArray().OfType<JsonNode>().Single(node => Value(item, node["name"]) == name);
                return (Value(item, field["value"]), field["type"]!.GetValue<int>());
            }
        }
        finally { CryptographicOperations.ZeroMemory(key); }
        Console.WriteLine("PASS: SafeInCloud and Sticky Password XML, linked groups, hidden fields, TOTP, cards, and validation before encrypted upload.");
    }

    private static void AssertEncrypted(JsonObject payload, params string[] secrets)
    {
        var body = payload.ToJsonString();
        Require(secrets.All(secret => !body.Contains(secret, StringComparison.Ordinal)), "Plaintext fixture values must never reach the endpoint.");
    }

    private static void Require(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    private sealed class ImportEndpoint : HttpMessageHandler
    {
        internal int Requests { get; private set; }
        internal JsonObject? Payload { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellation)
        {
            Require(request.Method == HttpMethod.Post &&
                request.RequestUri is { Host: "xml-import.invalid", AbsolutePath: "/api/ciphers/import" }, "Unexpected XML endpoint.");
            Requests++;
            Payload = JsonNode.Parse(await request.Content!.ReadAsStringAsync(cancellation))!.AsObject();
            return new(HttpStatusCode.NoContent);
        }
    }
}

internal static partial class V2SignInChecks
{
    private static async Task VerifyVendorXmlV2Async(VaultSession session, V2Server server)
    {
        var cancellation = CancellationToken.None;
        foreach (var (format, fixture, title, secret) in new[]
        {
            (VaultImportFormat.SafeInCloudXml, VendorXmlImportChecks.SafeInCloud, "门户 & Portal", " primary fixture "),
            (VaultImportFormat.StickyPasswordXml, VendorXmlImportChecks.StickyPassword, "Portal", " outer spaces & fixtures "),
        })
        {
            Assert(await session.ImportBackupAsync(Encoding.UTF8.GetBytes(fixture), format, null, cancellation) == 3,
                "The vendor XML format reaches the V2 importer.");
            await session.SyncAsync(cancellation);
            var drafts = server.LastImportedIds.Select(id => session.ReadEditDraft(id)!).ToArray();
            var login = drafts.Single(draft => draft.Fields["name"] == title);
            Assert(login.Fields["password"] == secret, "The imported password survives encrypted V2 sync.");
            if (format == VaultImportFormat.SafeInCloudXml)
                Assert(drafts.Any(draft => draft.Type == 3 && draft.Fields["expYear"] == "2029")
                    && login.CustomFields!.Any(field => field.Name == "Recovery" && field.Type == VaultFieldType.Hidden)
                    && Totp.Generate(login.Fields["totp"], DateTimeOffset.UnixEpoch) is not null,
                    "Payment card, hidden custom field and TOTP survive encrypted V2 sync.");
            else
                Assert(login.Fields["notes"] == "first\nsecond" && drafts.Any(draft => draft.Fields["name"] == "unlinked"),
                    "Sticky Password comments and unlinked records survive encrypted V2 sync.");
        }
        Console.WriteLine("PASS: SafeInCloud and Sticky Password XML encrypted V2 sync round-trips.");
    }
}
