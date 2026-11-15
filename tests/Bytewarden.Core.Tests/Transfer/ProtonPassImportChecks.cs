using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Bytewarden.Core;

internal static class ProtonPassImportChecks
{
    internal const string Export = """
        {
          "encrypted": false,
          "vaults": {
            "primary": { "name": "Work", "items": [
              { "state": 1, "pinned": true, "data": {
                "type": "login", "metadata": { "name": "Imported service", "note": "a private note" },
                "content": { "itemUsername": "sample-user", "itemEmail": "sample@example.invalid",
                  "password": " secret with spaces ", "totpUri": "otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP",
                  "urls": ["https://legacy-fallback.invalid"], "autofillUrls": [
                    { "url": "https://first.invalid", "mode": 1 },
                    { "url": "https://second.invalid", "mode": 6 }
                  ] },
                "extraFields": [{ "fieldName": "Recovery", "type": "hidden", "data": { "content": "private recovery" } }]
              }},
              { "state": 1, "aliasEmail": "alias@example.invalid", "data": {
                "type": "alias", "metadata": { "name": "Alias" }, "content": {}
              }},
              { "state": 1, "data": { "type": "creditCard", "metadata": { "name": "Card" },
                "content": { "number": "4111111111111111", "cardholderName": "Sample Name",
                  "expirationDate": "2029-05", "verificationNumber": "007", "pin": "0034" }
              }},
              { "state": 1, "data": { "type": "identity", "metadata": { "name": "Identity" },
                "content": { "fullName": "Sample Middle Name", "streetAddress": "One Sample Road",
                  "extraWorkDetails": [{ "fieldName": "Extension", "type": "text", "data": { "content": "324" } }] }
              }},
              { "state": 1, "data": { "type": "sshKey", "metadata": { "name": "Key" },
                "content": { "privateKey": "synthetic key bytes", "publicKey": "synthetic public bytes", "fingerprint": "synthetic fingerprint" }
              }},
              { "state": 1, "data": { "type": "custom", "metadata": { "name": "Bank" }, "content": {},
                "extraFields": [
                  { "fieldName": "Bank Name", "type": "text", "data": { "content": "Sample Bank" } },
                  { "fieldName": "Account Number", "type": "hidden", "data": { "content": "000012" } },
                  { "fieldName": "Account Type", "type": "text", "data": { "content": "Checking" } }
                ]
              }},
              { "state": 2, "data": { "type": "note", "metadata": { "name": "Old item" }, "content": {} } }
            ]},
            "other": { "name": "Work/Nested", "folders": [
              { "folderId": "leaf", "parentFolderId": "parent", "name": "Child" },
              { "folderId": "parent", "parentFolderId": null, "name": "Documents" }
            ], "items": [
              { "state": 1, "folderId": "leaf", "data": { "type": "custom", "metadata": { "name": "Passport" }, "content": {},
                "extraFields": [
                  { "fieldName": "Full Name", "type": "text", "data": { "content": "Sample Middle Name" } },
                  { "fieldName": "Passport Number", "type": "hidden", "data": { "content": "000123" } },
                  { "fieldName": "Expiry Date", "type": "timestamp", "data": { "timestamp": "2030-05-06" } }
                ]
              }},
              { "state": 1, "data": { "type": "custom", "metadata": { "name": "License" }, "content": {},
                "extraFields": [
                  { "fieldName": "License Number", "type": "hidden", "data": { "content": "000234" } },
                  { "fieldName": "Date of Birth", "type": "timestamp", "data": { "timestamp": "1999-12-31" } }
                ]
              }},
              { "state": 1, "data": { "type": "wifi", "metadata": { "name": "Wi-Fi" },
                "content": { "ssid": "Fixture network", "password": "private wireless", "security": 3, "sections": [
                  { "sectionName": "Recovery", "sectionFields": [
                    { "fieldName": "Second OTP", "type": "totp", "data": { "totpUri": "otpauth://totp/Secondary?secret=JBSWY3DPEHPK3PXP" } }
                  ]}
                ]}
              }},
              { "state": 1, "data": { "type": "newKind", "metadata": { "name": "Future" },
                "content": { "structured": { "secret": "private future data" } }
              }}
            ]}
          }
        }
        """;

    internal static async Task RunAsync()
    {
        var key = RandomNumberGenerator.GetBytes(64);
        try
        {
            using var transport = new ImportTransport();
            using var http = new HttpClient(transport);
            var destination = Guid.NewGuid();
            var destinationName = BitwardenCrypto.EncryptText("Restore here"u8, key);
            using var snapshot = JsonDocument.Parse($$"""{"folders":[{"id":"{{destination}}","name":"{{destinationName}}"}]}""");
            var account = new AccountProfile(Guid.NewGuid(), "fixture@example.invalid", AccountServer.SelfHosted, "https://migration.invalid");
            using var session = new VaultSession(new BitwardenClient(http), account, "fixture-token", null,
                new VaultSnapshot(Guid.NewGuid(), snapshot.RootElement.Clone()), key.ToArray(), "fixture-wrapped-key");
            Task<int> Import(byte[] data) => session.ImportBackupAsync(data, VaultImportFormat.ProtonPassJson, null, CancellationToken.None);

            foreach (var input in new[] { Encoding.UTF8.GetBytes(Export), Zip("Proton Pass/data.json"), Zip("data.json") })
            {
                Check(await Import(input) == 10, "Imports ten active records from both Proton Pass file layouts and bare JSON");
                var payload = transport.LastImport!;
                Check(!payload.ToJsonString().Contains("private recovery", StringComparison.Ordinal) &&
                    !payload.ToJsonString().Contains("Imported service", StringComparison.Ordinal),
                    "Request contains no plaintext names or credentials");
                var folders = payload["folders"]!.AsArray();
                var folderNames = folders.Select(folder => BitwardenCrypto.DecryptText(folder!["name"]!.ToString(), key)).ToArray();
                var passportFolder = payload["folderRelationships"]![6]!["value"]!.GetValue<int>();
                Check(folderNames.Length == 4 && folderNames.Contains("Work/Nested/Documents")
                    && folderNames[passportFolder] == "Work/Nested/Documents/Child", "Nested folder hierarchy and item relationships are retained");
                var records = payload["ciphers"]!.AsArray();
                var opened = records.ToDictionary(cipher => Read(cipher!, "name", cipher!["name"]!), cipher => cipher!);
                JsonNode login = opened["Imported service"];
                Check(login["favorite"]!.GetValue<bool>() && Read(login, "password", login["login"]!["password"]!) == " secret with spaces "
                    && Read(login, "uri", login["login"]!["uris"]![1]!["uri"]!) == "https://second.invalid"
                    && login["login"]!["uris"]![0]!["match"]!.GetValue<int>() == 3
                    && login["login"]!["uris"]![1]!["match"]!.GetValue<int>() == 5
                    && ReadField(login, "Proton Pass URL match mode", true) == "6: https://second.invalid"
                    && Read(login, "otp", login["login"]!["totp"]!).StartsWith("otpauth://", StringComparison.Ordinal)
                    && ReadField(login, "Recovery", true) == "private recovery"
                    && ReadField(login, "email", false) == "sample@example.invalid", "Login keeps favorite, two URLs, exact password, TOTP and extras");
                Check(Field("Alias", "login", "username") == "alias@example.invalid", "Alias becomes a login");
                Check(Field("Card", "card", "expMonth") == "5" && Field("Card", "card", "code") == "007" &&
                    ReadField(opened["Card"], "PIN", true) == "0034", "Card expiration and secrets round-trip");
                Check(Field("Identity", "identity", "middleName") == "Middle" && ReadField(opened["Identity"], "Extension", false) == "324",
                    "Identity and nested fields round-trip");
                Check(Field("Key", "sshKey", "keyFingerprint") == "synthetic fingerprint" && Field("Bank", "bankAccount", "accountNumber") == "000012"
                    && Field("Bank", "bankAccount", "accountType") == "checking", "SSH key and bank account map to dedicated item types");
                Check(Field("Passport", "passport", "givenName") == "Sample Middle" && Field("Passport", "passport", "expirationDate") == "2030-05-06"
                    && Field("License", "driversLicense", "licenseNumber") == "000234", "Dedicated document fields decrypt to the original values");
                Check(ReadField(opened["Wi-Fi"], "Password", true) == "private wireless" && ReadField(opened["Wi-Fi"], "Security", false) == "WPA3"
                    && ReadField(opened["Wi-Fi"], "Second OTP", true)!.StartsWith("otpauth://", StringComparison.Ordinal)
                    && ReadField(opened["Future"], "structured", true)!.Contains("private future data", StringComparison.Ordinal),
                    "Wi-Fi and future fields remain available with secret masking");

                string Field(string name, string section, string field) => Read(opened[name], field, opened[name][section]![field]!);
            }

            var simple = """{"items":[{"name":"Unfiled fixture","type":2},{"name":"Subfolder fixture","type":2,"folderId":"source"}],"folders":[{"id":"source","name":"Child/Grandchild"}]}""";
            Check(await session.ImportBackupAsync(Encoding.UTF8.GetBytes(simple), VaultImportFormat.BitwardenJson,
                null, destination, CancellationToken.None) == 2, "Legacy import accepts an existing destination");
            var routed = transport.LastImport!;
            Check(routed["folders"]![0]!["id"]!.ToString() == destination.ToString()
                && routed["folders"]![0]!["name"]!.ToString() == destinationName
                && BitwardenCrypto.DecryptText(routed["folders"]![1]!["name"]!.ToString(), key) == "Restore here/Child/Grandchild"
                && routed["folderRelationships"]![0]!["value"]!.GetValue<int>() == 0
                && routed["folderRelationships"]![1]!["value"]!.GetValue<int>() == 1, "Existing ID and nested folder indexes are correct");

            var posted = transport.Requests;
            foreach (var invalid in new[] { Encoding.UTF8.GetBytes(Export.Replace("false", "true", StringComparison.Ordinal)),
                """{"vaults":{"x":{"items":[{},null]}}}"""u8.ToArray(),
                """{"vaults":{"x":{"folders":[{"folderId":"a","parentFolderId":"a","name":"Cycle"}],"items":[]}}}"""u8.ToArray(),
                Zip("../data.json"), Zip("data.pgp"), Zip("data.json", "Proton Pass/data.json") })
            {
                try { await Import(invalid); throw new InvalidOperationException("Invalid import was accepted"); }
                catch (VaultInputException) { }
            }
            Check(transport.Requests == posted, "Bad archives and encrypted exports never submit a request");
        }
        finally { CryptographicOperations.ZeroMemory(key); }
        Console.WriteLine("PASS: Proton Pass JSON and ZIP import, vault-to-folder mapping, all eight item types, masked fields, malformed imports, and encrypted wire payloads.");

        string? ReadField(JsonNode record, string label, bool hidden)
        {
            var field = record["fields"]!.AsArray().Single(field => Read(record, "field name", field!["name"]!) == label)!;
            Check(field["type"]!.GetValue<int>() == (hidden ? 1 : 0), "Field type remains intact");
            return Read(record, "field value", field["value"]!);
        }

        string Read(JsonNode record, string name, JsonNode field)
        {
            var itemKey = BitwardenCrypto.UnwrapSymmetricKey(record["key"]!.ToString(), key);
            try { return BitwardenCrypto.DecryptText(field.ToString(), itemKey) ?? throw new InvalidOperationException(name); }
            finally { CryptographicOperations.ZeroMemory(itemKey); }
        }
    }

    private static byte[] Zip(params string[] paths)
    {
        using var bytes = new MemoryStream();
        using (var zip = new ZipArchive(bytes, ZipArchiveMode.Create, leaveOpen: true))
            foreach (var path in paths)
            {
                using var item = zip.CreateEntry(path).Open();
                item.Write(Encoding.UTF8.GetBytes(Export));
            }
        return bytes.ToArray();
    }

    private static void Check(bool test, string message)
    {
        if (!test) throw new InvalidOperationException(message);
    }

    private sealed class ImportTransport : HttpMessageHandler
    {
        public int Requests { get; private set; }
        public JsonObject? LastImport { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Check(request.RequestUri is { Host: "migration.invalid", AbsolutePath: "/api/ciphers/import" }
                && request.Method == HttpMethod.Post, "Unexpected fixture endpoint");
            Requests++;
            LastImport = JsonNode.Parse(await request.Content!.ReadAsStringAsync(cancellationToken))!.AsObject();
            return new HttpResponseMessage(HttpStatusCode.NoContent);
        }
    }
}
