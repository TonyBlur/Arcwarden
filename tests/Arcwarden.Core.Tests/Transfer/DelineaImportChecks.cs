using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Arcwarden.Core;

internal static class DelineaImportChecks
{
    internal const string Csv = """
        Secret Name,Username,URL,Password,Notes,Date Created,Expires,Folder,TOTP Key,TOTP Backup Codes
        "Web, portal",example-user,https://web.invalid/," trailing ""quote"" ","first line
        second line",2026-01-02,,\Projects\West,JBSWY3DPEHPK3PXP,"one,two"

        Secret Name,Password,Recovery phrase,Date Created,Expires,Folder
        Recovery note,local fixture secret,fake phrase,2026-01-03,,\Projects\West
        """;

    internal const string Xml = """
        <?xml version="1.0" encoding="utf-8"?>
        <ImportFile xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
          <Folders>
            <Folder><FolderPath>\Projects\West</FolderPath></Folder>
            <Folder><FolderPath>\Projects\Empty</FolderPath></Folder>
          </Folders>
          <Secrets>
            <Secret>
              <SecretName>XML &amp; portal</SecretName><FolderPath>\Projects\West</FolderPath>
              <TotpKey>JBSWY3DPEHPK3PXP</TotpKey>
              <TotpBackupCodes><Code>xml-one</Code><Code>xml-two</Code></TotpBackupCodes>
              <SecretItems>
                <SecretItem><Slug>url</Slug><Value>https://web.invalid/</Value></SecretItem>
                <SecretItem><Slug>url</Slug><Value>https://second.invalid/</Value></SecretItem>
                <SecretItem><Slug>username</Slug><Value>xml-user</Value></SecretItem>
                <SecretItem><Slug>password</Slug><Value> xml fixture password </Value></SecretItem>
                <SecretItem><FieldName>Another secret</FieldName><Slug>password</Slug><Value>secondary fixture</Value></SecretItem>
                <SecretItem><Slug>notes</Slug><Value><![CDATA[one & two]]></Value></SecretItem>
                <SecretItem><Slug>unused</Slug><Value xsi:nil="true" /></SecretItem>
              </SecretItems>
            </Secret>
            <Secret>
              <SecretName>XML secure note</SecretName><TotpKey>literal unsupported key</TotpKey>
              <SecretItems>
                <SecretItem><FieldName>Token</FieldName><Slug>password</Slug><Value>note fixture token</Value></SecretItem>
              </SecretItems>
            </Secret>
          </Secrets>
        </ImportFile>
        """;

    internal static async Task RunAsync()
    {
        var key = RandomNumberGenerator.GetBytes(64);
        try
        {
            using var endpoint = new Endpoint();
            using var http = new HttpClient(endpoint);
            var target = Guid.NewGuid();
            var snapshot = JsonSerializer.SerializeToElement(new
            {
                folders = new[] { new { id = target, name = BitwardenCrypto.EncryptText("Destination"u8, key) } },
            });
            using var vault = new VaultSession(new BitwardenClient(http),
                new AccountProfile(Guid.NewGuid(), "delinea@example.invalid", AccountServer.SelfHosted, "https://delinea-test.invalid"),
                "fixture-token", null, new VaultSnapshot(Guid.NewGuid(), snapshot), key.ToArray(), "fixture-envelope");
            Task<int> Import(string content, VaultImportFormat format, CancellationToken token = default) =>
                vault.ImportBackupAsync(Encoding.UTF8.GetBytes(content), format, null, target, token);

            Require(await Import("\uFEFF" + Csv, VaultImportFormat.DelineaCsv) == 2, "Import both CSV templates with UTF-8 BOM.");
            var csv = endpoint.Payload!;
            var login = csv["ciphers"]![0]!;
            var note = csv["ciphers"]![1]!;
            Require(Open(login, login["name"]) == "Web, portal" && Open(login, login["login"]!["password"]) == " trailing \"quote\" "
                && Open(login, login["login"]!["username"]) == "example-user"
                && Open(login, login["notes"]).Replace("\r\n", "\n", StringComparison.Ordinal) == "first line\nsecond line"
                && Open(login, login["login"]!["totp"]) == "JBSWY3DPEHPK3PXP"
                && Custom(login, "TOTP Backup Codes") == ("one,two", 1), "CSV preserves quoted credentials, multiline notes and TOTP.");
            Require(note["type"]!.GetValue<int>() == 2 && Custom(note, "Password") == ("local fixture secret", 1)
                && Custom(note, "Recovery phrase") == ("fake phrase", 1), "CSV with no URL becomes a secure note with hidden secrets.");
            VerifyPayload(csv, ["Destination", "Destination/Projects/West"], [1, 1], ["trailing", "local fixture secret", "JBSWY3DPEHPK3PXP"]);

            Require(await Import(Xml, VaultImportFormat.DelineaXml) == 2, "Import Delinea XML secrets.");
            var xml = endpoint.Payload!;
            login = xml["ciphers"]![0]!;
            note = xml["ciphers"]![1]!;
            Require(Open(login, login["name"]) == "XML & portal" && Open(login, login["login"]!["password"]) == " xml fixture password "
                && Open(login, login["login"]!["username"]) == "xml-user" && Open(login, login["notes"]) == "one & two"
                && Open(login, login["login"]!["totp"]) == "JBSWY3DPEHPK3PXP"
                && login["login"]!["uris"]!.AsArray().Select(uri => Open(login, uri!["uri"]))
                    .SequenceEqual(["https://web.invalid/", "https://second.invalid/"]), "XML retains login fields and all URLs.");
            Require(Custom(login, "Another secret") == ("secondary fixture", 1)
                && Custom(login, "TOTP Backup Codes") == ("xml-one\nxml-two", 1)
                && Custom(note, "Token") == ("note fixture token", 1)
                && Custom(note, "TOTP Key") == ("literal unsupported key", 1), "XML additional credentials remain hidden.");
            VerifyPayload(xml, ["Destination", "Destination/Projects/West", "Destination/Projects/Empty"], [1, 0],
                ["xml fixture password", "secondary fixture", "xml-one", "note fixture token"]);

            var utf16 = Encoding.Unicode.GetPreamble().Concat(Encoding.Unicode.GetBytes(Csv)).ToArray();
            Require(await vault.ImportBackupAsync(utf16, VaultImportFormat.DelineaCsv, null, target, default) == 2, "Accept UTF-16 CSV.");
            foreach (var (format, invalid) in new[]
            {
                (VaultImportFormat.DelineaCsv, "title,url\nexample,https://web.invalid/"),
                (VaultImportFormat.DelineaCsv, Csv + "\nmalformed,short"),
                (VaultImportFormat.DelineaCsv, "Secret Name,Password\nbad,\"unterminated"),
                (VaultImportFormat.DelineaXml, "<Other><Secrets /></Other>"),
                (VaultImportFormat.DelineaXml, "<!DOCTYPE ImportFile [<!ENTITY fixture 'local'>]><ImportFile />"),
            })
            {
                try { await Import(invalid, format); throw new InvalidOperationException("Invalid export accepted."); }
                catch (VaultInputException) { }
            }
            using var cancellation = new CancellationTokenSource();
            cancellation.Cancel();
            try { await Import(Xml, VaultImportFormat.DelineaXml, cancellation.Token); throw new InvalidOperationException("Canceled import completed."); }
            catch (OperationCanceledException) { }
            Require(endpoint.Requests == 3, "Invalid or canceled imports make no request.");

            string Open(JsonNode item, JsonNode? value)
            {
                var itemKey = BitwardenCrypto.UnwrapSymmetricKey(item["key"]!.ToString(), key);
                try { return BitwardenCrypto.DecryptText(value?.ToString(), itemKey) ?? ""; }
                finally { CryptographicOperations.ZeroMemory(itemKey); }
            }

            (string Value, int Type) Custom(JsonNode item, string label)
            {
                var field = item["fields"]!.AsArray().OfType<JsonNode>().Single(node => Open(item, node["name"]) == label);
                return (Open(item, field["value"]), field["type"]!.GetValue<int>());
            }

            void VerifyPayload(JsonNode payload, string[] names, int[] itemFolders, string[] secrets)
            {
                Require(payload["folders"]!.AsArray().Select(folder => BitwardenCrypto.DecryptText(folder!["name"]!.ToString(), key))
                        .SequenceEqual(names)
                    && payload["folderRelationships"]!.AsArray().Select(link => link!["value"]!.GetValue<int>()).SequenceEqual(itemFolders),
                    "Source folders and item relationships are preserved under the destination.");
                var json = payload.ToJsonString();
                Require(secrets.All(secret => !json.Contains(secret, StringComparison.Ordinal)), "Plaintext fixture reached the API request.");
            }
        }
        finally { CryptographicOperations.ZeroMemory(key); }

        Console.WriteLine("PASS: Delinea CSV and XML import, multiple templates, hidden credentials, TOTP, destination folders, and validation before upload.");
    }

    private static void Require(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    private sealed class Endpoint : HttpMessageHandler
    {
        internal int Requests { get; private set; }
        internal JsonObject? Payload { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellation)
        {
            Require(request.Method == HttpMethod.Post
                && request.RequestUri is { Host: "delinea-test.invalid", AbsolutePath: "/api/ciphers/import" }, "Unexpected import endpoint.");
            Requests++;
            Payload = JsonNode.Parse(await request.Content!.ReadAsStringAsync(cancellation))!.AsObject();
            return new(HttpStatusCode.NoContent);
        }
    }
}

internal static partial class V2SignInChecks
{
    private static async Task VerifyDelineaV2Async(VaultSession session, V2Server server)
    {
        foreach (var (format, content, name, secret) in new[]
        {
            (VaultImportFormat.DelineaCsv, DelineaImportChecks.Csv, "Web, portal", " trailing \"quote\" "),
            (VaultImportFormat.DelineaXml, DelineaImportChecks.Xml, "XML & portal", " xml fixture password "),
        })
        {
            Assert(await session.ImportBackupAsync(Encoding.UTF8.GetBytes(content), format, null, default) == 2,
                "Delinea format reaches the V2 importer.");
            await session.SyncAsync(default);
            var drafts = server.LastImportedIds.Select(id => session.ReadEditDraft(id)!).ToArray();
            var login = drafts.Single(item => item.Fields["name"] == name);
            Assert(login.Fields["password"] == secret && login.Fields["totp"] == "JBSWY3DPEHPK3PXP"
                && login.CustomFields!.Any(field => field.Name == "TOTP Backup Codes" && field.Type == VaultFieldType.Hidden)
                && drafts.Any(item => item.Type == 2), "Delinea credentials, backup codes and notes survive encrypted V2 sync.");
        }
        Console.WriteLine("PASS: Delinea CSV and XML encrypted V2 round-trips.");
    }
}
