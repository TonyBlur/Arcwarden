using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Arcwarden.Core;

internal static class RoboFormImportChecks
{
    internal const string Export = """"
        Name,Url,MatchUrl,Login,Pwd,Note,Folder,RfFieldsV2
        RoboForm login,portal.invalid,,fixture-user," private fixture password ","Line one
        Line two, with ""quotes""",/Work\Accounts,"User ID$,,,txt,fixture-user","Password$,,,pwd, private fixture password ","User ID$,,,txt,other-user","Password$,,,pwd,other,fixture","TOTP KEY$,,,txt,JBSWY3DPEHPK3PXP","Extra,,,txt,free text","Protected,,,pwd,fixture recovery","-no-name-,,,txt,unnamed value"
        RoboForm note,,,,,Safe note,/Work\Accounts
        RoboForm bookmark,https://bookmark.invalid,,,,,/
        """";

    private const string Legacy = """
        Name,URL,Login,Password,Note,Folder,Rf_fields
        RoboForm legacy,https://legacy.invalid,legacy-user, legacy fixture password ,,/Old/Services,Custom:txt:example,Checked:yes:rck:1,Private:pwd:part:rest
        """;

    public static async Task RunAsync()
    {
        var key = RandomNumberGenerator.GetBytes(64);
        try
        {
            using var server = new RoboFormTransport();
            using var http = new HttpClient(server);
            var target = Guid.NewGuid();
            var snapshot = JsonSerializer.SerializeToElement(new
            {
                folders = new[] { new { id = target, name = BitwardenCrypto.EncryptText("Destination"u8, key) } },
                ciphers = Array.Empty<object>(),
            });
            var account = new AccountProfile(Guid.NewGuid(), "fixture@example.invalid", AccountServer.SelfHosted, "https://migration.invalid");
            using var session = new VaultSession(new BitwardenClient(http), account, "fixture-token", null,
                new VaultSnapshot(Guid.NewGuid(), snapshot), key.ToArray(), "fixture-encrypted-user-key");

            Task<int> Import(string source, Guid? folder = null) =>
                session.ImportBackupAsync(Encoding.UTF8.GetBytes(source), VaultImportFormat.RoboFormCsv, null, folder, CancellationToken.None);
            Check(await Import("\uFEFF" + Export, target) == 3, "RoboForm variable column counts imported");
            var login = Cipher(0);
            Check(login["type"]!.GetValue<int>() == 1 && Field(login, "login", "username") == "fixture-user"
                && Field(login, "login", "password") == " private fixture password "
                && Field(login, "login", "totp") == "JBSWY3DPEHPK3PXP"
                && Open(login, login["login"]!["uris"]![0]!["uri"]!) == "http://portal.invalid"
                && Open(login, login["notes"]!).Replace("\r\n", "\n", StringComparison.Ordinal) == "Line one\nLine two, with \"quotes\"",
                "Login fields, TOTP, bare domain, password whitespace and multiline notes survived");
            Check(login["fields"]!.AsArray().Count == 5
                && Custom(login, "Alternate User ID 1") == ("other-user", false)
                && Custom(login, "Alternate Password 1") == ("other,fixture", true)
                && Custom(login, "Extra") == ("free text", false)
                && Custom(login, "Protected") == ("fixture recovery", true)
                && Custom(login, "Field") == ("unnamed value", false),
                "Custom fields with commas and masked passwords survived, while duplicated login fields were removed");
            var groups = server.Payload!["folders"]!.AsArray();
            var relations = server.Payload["folderRelationships"]!.AsArray();
            Check(groups.Count == 2 && BitwardenCrypto.DecryptText(groups[1]!["name"]!.ToString(), key) == "Destination/Work/Accounts"
                && relations.Select(relation => relation!["value"]!.GetValue<int>()).SequenceEqual([1, 1, 0]),
                "Both path separators map to nested folders and a root bookmark uses the selected destination");
            Check(Cipher(1)["type"]!.GetValue<int>() == 2 && Open(Cipher(1), Cipher(1)["notes"]!) == "Safe note"
                && Cipher(2)["type"]!.GetValue<int>() == 1 && Cipher(2)["login"]!["password"] is null,
                "Safenotes and bookmarks become secure notes and URL-only logins");
            var wire = server.Payload.ToJsonString();
            Check(!wire.Contains("private fixture password", StringComparison.Ordinal)
                && !wire.Contains("fixture recovery", StringComparison.Ordinal)
                && !wire.Contains("JBSWY3DPEHPK3PXP", StringComparison.Ordinal), "RoboForm credentials are encrypted before upload");

            Check(await Import(Legacy) == 1, "Legacy Password and Rf_fields converted");
            var legacy = Cipher(0);
            Check(Field(legacy, "login", "password") == " legacy fixture password "
                && Custom(legacy, "Custom") == ("example", false)
                && Custom(legacy, "Checked") == ("yes", false)
                && Custom(legacy, "Private") == ("part:rest", true), "Legacy fields and password alias survived");
            Check(await Import("Name,Note\nMinimal safenote,contents\n") == 1
                && Cipher(0)["type"]!.GetValue<int>() == 2, "A minimal safenote-only export is supported");

            var requests = server.Requests;
            foreach (var invalid in new[]
            {
                "Foo,Bar\nx,y", "Name,Name,Note\nOne,Two,hello", "Name,Note\nA note,\"unterminated",
                "Name,URL,Pwd\nFirst,https://one.invalid,secret,Unexpected",
                "Name,Note,RfFieldsV2\nFirst,valid,\nSecond,invalid,malformed",
            })
            {
                try { await Import(invalid); throw new InvalidOperationException("Malformed RoboForm CSV was accepted"); }
                catch (VaultInputException) { }
            }
            Check(server.Requests == requests, "Malformed input cannot partially upload earlier rows");

            JsonNode Cipher(int index) => server.Payload!["ciphers"]![index]!;
            string Field(JsonNode item, string part, string name) => Open(item, item[part]![name]!);
            (string Value, bool Hidden) Custom(JsonNode item, string name)
            {
                var field = item["fields"]!.AsArray().Single(node => Open(item, node!["name"]!) == name)!;
                return (Open(item, field["value"]!), field["type"]!.GetValue<int>() == 1);
            }
            string Open(JsonNode item, JsonNode value)
            {
                var itemKey = BitwardenCrypto.UnwrapSymmetricKey(item["key"]!.ToString(), key);
                try { return BitwardenCrypto.DecryptText(value.ToString(), itemKey)!; }
                finally { CryptographicOperations.ZeroMemory(itemKey); }
            }
        }
        finally { CryptographicOperations.ZeroMemory(key); }
        Console.WriteLine("PASS: current and legacy RoboForm CSV, TOTP, masked alternate fields, bookmarks, safenotes, folders, encrypted transport and malformed inputs.");
    }

    private static void Check(bool condition, string reason)
    {
        if (!condition) throw new InvalidOperationException(reason);
    }

    private sealed class RoboFormTransport : HttpMessageHandler
    {
        internal JsonObject? Payload { get; private set; }
        internal int Requests { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellation)
        {
            Check(request.Method == HttpMethod.Post && request.RequestUri is { Host: "migration.invalid", AbsolutePath: "/api/ciphers/import" },
                "Unexpected RoboForm synthetic endpoint");
            ++Requests;
            Payload = JsonNode.Parse(await request.Content!.ReadAsStringAsync(cancellation))!.AsObject();
            return new(HttpStatusCode.NoContent);
        }
    }
}
