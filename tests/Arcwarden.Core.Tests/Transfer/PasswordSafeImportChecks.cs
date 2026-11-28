using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Arcwarden.Core;

internal static class PasswordSafeImportChecks
{
    internal const string Export = """
        <?xml version="1.0" encoding="UTF-8"?>
        <passwordsafe delimiter="»" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:noNamespaceSchemaLocation="pwsafe.xsd">
          <EmptyGroups><EGName>Work.Empty</EGName></EmptyGroups>
          <entry id="1">
            <group>Work.Projects</group><title><![CDATA[门户 & Portal]]></title>
            <username>fixture-user</username><password><![CDATA[ synthetic current secret ]]></password>
            <url>https://portal.invalid/login</url><email>companion@example.invalid</email>
            <notes><![CDATA[first line»second & final line]]></notes>
            <twofactorkey> jbsw y3dp ehpk 3pxp </twofactorkey><totptimestep>45</totptimestep><totplength>8</totplength>
            <custom_fields>
              <custom_field><name>Internal reference</name><value>00042</value></custom_field>
              <custom_field><name>Recovery</name><value> synthetic recovery </value><sensitive>1</sensitive></custom_field>
            </custom_fields>
            <pwhistory>
              <status>1</status><max>8</max><num>3</num>
              <history_entries>
                <history_entry num="1"><changed><date>2020-01-02</date><time>12:00:00</time></changed><oldpassword>legacy fixture</oldpassword></history_entry>
                <history_entry num="2"><changedx>2021-02-03T09:30:00+02:00</changedx><oldpassword>recent fixture</oldpassword></history_entry>
                <history_entry num="3"><oldpassword>undated fixture</oldpassword></history_entry>
              </history_entries>
            </pwhistory>
          </entry>
          <entry id="2"><title>Note fixture</title><password></password><notes>private fixture note</notes></entry>
          <entry id="3"><title>Custom epoch fixture</title><password> </password><twofactorkey>JBSWY3DPEHPK3PXP</twofactorkey>
            <totpstarttime>2024-10-15T00:00:00Z</totpstarttime></entry>
        </passwordsafe>
        """;

    internal static async Task RunAsync()
    {
        var key = RandomNumberGenerator.GetBytes(64);
        try
        {
            using var server = new ImportEndpoint();
            using var http = new HttpClient(server);
            var account = new AccountProfile(Guid.NewGuid(), "fixture@example.invalid", AccountServer.SelfHosted, "https://passwordsafe-import.invalid");
            var destination = Guid.NewGuid();
            var body = JsonSerializer.SerializeToElement(new
            {
                folders = new[] { new { id = destination, name = BitwardenCrypto.EncryptText("Destination"u8, key) } },
                ciphers = Array.Empty<object>(),
            });
            using var vault = new VaultSession(new BitwardenClient(http), account, "fixture-token", null,
                new VaultSnapshot(Guid.NewGuid(), body), key.ToArray(), "fixture-envelope");
            Task<int> Import(string xml, CancellationToken cancellation = default) =>
                vault.ImportBackupAsync(Encoding.UTF8.GetBytes(xml), VaultImportFormat.PasswordSafeXml, null, destination, cancellation);

            Require(await Import("\uFEFF" + Export) == 3, "All Password Safe records were imported.");
            var payload = server.Payload!;
            var login = payload["ciphers"]![0]!;
            var note = payload["ciphers"]![1]!;
            var custom = payload["ciphers"]![2]!;
            Require(Value(login, login["name"]) == "门户 & Portal" &&
                Value(login, login["login"]!["password"]) == " synthetic current secret " &&
                Value(login, login["login"]!["username"]) == "fixture-user" &&
                Value(login, login["login"]!["uris"]![0]!["uri"]) == "https://portal.invalid/login" &&
                Value(login, login["notes"]) == "first line\nsecond & final line", "XML Unicode, password spaces, URL and notes survive.");
            var totp = Totp.Generate(Value(login, login["login"]!["totp"]), DateTimeOffset.UnixEpoch.AddSeconds(50));
            Require(totp is { Period: 45, Value.Length: 8 }, "Password Safe custom TOTP works in Arcwarden.");
            Require(Field(login, "Recovery") == (" synthetic recovery ", 1) &&
                Field(login, "Internal reference") == ("00042", 0) && Field(login, "Previous password") == ("undated fixture", 1),
                "Custom fields keep their visibility, exact values and undated secrets.");
            var history = login["passwordHistory"]!.AsArray();
            Require(history.Count == 2 &&
                Value(login, history[0]!["password"]) == "recent fixture" &&
                history[0]!["lastUsedDate"]!.ToString() == "2021-02-03T07:30:00.0000000+00:00" &&
                Value(login, history[1]!["password"]) == "legacy fixture", "History is ordered and supports old timestamps.");
            Require(note["type"]!.GetValue<int>() == 2 && Value(note, note["notes"]) == "private fixture note" &&
                Value(custom, custom["login"]!["password"]) == " " && custom["login"]!["totp"] is null &&
                Field(custom, "TOTP key") == ("JBSWY3DPEHPK3PXP", 1) && Field(custom, "TOTP start time").Text == "2024-10-15T00:00:00Z",
                "Note typing and hidden preservation of a nonstandard TOTP start time are correct.");
            var folders = payload["folders"]!.AsArray().Select(folder =>
                BitwardenCrypto.DecryptText(folder!["name"]!.ToString(), key)).ToArray();
            Require(folders.SequenceEqual(new[] { "Destination", "Destination/Work/Empty", "Destination/Work/Projects" }) &&
                payload["folderRelationships"]![0]!["value"]!.GetValue<int>() == 2 &&
                payload["folderRelationships"]![1]!["value"]!.GetValue<int>() == 0, "Group paths and empty groups survive under the chosen folder.");
            Require(new[] { "synthetic current secret", "synthetic recovery", "recent fixture", "JBSWY3DPEHPK3PXP", "Work/Projects" }
                .All(value => !payload.ToJsonString().Contains(value, StringComparison.Ordinal)), "No clear-text credentials or nested group names reach the server.");

            foreach (var invalid in new[]
            {
                "<KeePassFile/>",
                "<passwordsafe><entry><title>Missing password</title></entry></passwordsafe>",
                Export.Replace("</passwordsafe>", "<entry><title>Missing password</title></entry></passwordsafe>", StringComparison.Ordinal),
                "<passwordsafe><entry><title>Duplicate</title><password>one</password><password>two</password></entry></passwordsafe>",
                "<!DOCTYPE passwordsafe [<!ENTITY sample 'fixture'>]><passwordsafe/>",
            })
            {
                try { await Import(invalid); throw new InvalidOperationException("Invalid XML reached the import endpoint."); }
                catch (VaultInputException) { }
            }
            using var stop = new CancellationTokenSource();
            stop.Cancel();
            try { await Import(Export, stop.Token); throw new InvalidOperationException("Canceled XML import reached the endpoint."); }
            catch (OperationCanceledException) { }
            Require(server.Requests == 1, "Invalid and canceled imports submit no partial write.");

            string Value(JsonNode item, JsonNode? field)
            {
                var itemKey = BitwardenCrypto.UnwrapSymmetricKey(item["key"]!.ToString(), key);
                try { return BitwardenCrypto.DecryptText(field?.ToString(), itemKey) ?? ""; }
                finally { CryptographicOperations.ZeroMemory(itemKey); }
            }

            (string Text, int Type) Field(JsonNode item, string name)
            {
                var field = item["fields"]!.AsArray().OfType<JsonNode>().Single(node => Value(item, node["name"]) == name);
                return (Value(item, field["value"]), field["type"]!.GetValue<int>());
            }
        }
        finally { CryptographicOperations.ZeroMemory(key); }
        Console.WriteLine("PASS: Password Safe XML, dated history, TOTP and protected fields, destination folders, encrypted upload and validation before upload.");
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
                request.RequestUri is { Host: "passwordsafe-import.invalid", AbsolutePath: "/api/ciphers/import" }, "Unexpected Password Safe endpoint.");
            Requests++;
            Payload = JsonNode.Parse(await request.Content!.ReadAsStringAsync(cancellation))!.AsObject();
            return new(HttpStatusCode.NoContent);
        }
    }
}

internal static partial class V2SignInChecks
{
    private static async Task VerifyPasswordSafeV2Async(VaultSession session, V2Server server)
    {
        var cancellation = CancellationToken.None;
        var xml = Encoding.UTF8.GetBytes(PasswordSafeImportChecks.Export);
        Assert(await session.ImportBackupAsync(xml, VaultImportFormat.PasswordSafeXml, null, cancellation) == 3,
            "Password Safe XML reaches the V2 importer.");
        await session.SyncAsync(cancellation);
        var drafts = server.LastImportedIds.Select(id => session.ReadEditDraft(id)!).ToArray();
        var login = drafts.Single(draft => draft.Fields["name"] == "门户 & Portal");
        Assert(login.Fields["totp"].Contains("period=45", StringComparison.Ordinal) &&
            login.CustomFields!.Any(field => field.Name == "Recovery" && field.Type == VaultFieldType.Hidden) &&
            session.ReadPasswordHistory(login.Id).First().Password == "recent fixture" &&
            drafts.Any(draft => draft.Type == 2 && draft.Fields["name"] == "Note fixture"),
            "Password Safe items, TOTP, masked fields and history survive V2 import and sync.");
        Console.WriteLine("PASS: Password Safe XML encrypted V2 sync round-trip.");
    }
}
