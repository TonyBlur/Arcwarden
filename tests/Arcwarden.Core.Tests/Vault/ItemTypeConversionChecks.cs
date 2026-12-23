using System.Text.Json.Nodes;
using Arcwarden.Core;

internal static class ItemTypeConversionChecks
{
    internal static async Task RunAsync()
    {
        foreach (var userKeyBytes in new[] { 32, 64 })
            await VerifyLegacyConversionsAsync(userKeyBytes);
        await V2SignInChecks.VerifyItemTypeConversionV2Async();
        Console.WriteLine("PASS: legacy (32/64-byte) and V2 personal-blob item type conversions, field/custom-field preservation, SSH key conversion, and passkey/restricted-org guards.");
    }

    private static async Task VerifyLegacyConversionsAsync(int userKeyBytes)
    {
        using var server = new OrganizationChecks.OrganizationServer(userKeyBytes);
        using var http = new HttpClient(server);
        using var session = server.Open(http);
        var token = CancellationToken.None;

        // 1. Create a personal Login item with websites, notes, custom fields, and favorite.
        var loginDraft = VaultSession.NewDraft(1) with
        {
            Favorite = true,
            Fields = new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["name"] = "Convertible Account",
                ["notes"] = "Important preserved notes",
                ["username"] = "alice@example.invalid",
                ["password"] = "InitialSecret#1234",
                ["totp"] = "",
            },
            Websites = [new("https://login.example.invalid")],
            CustomFields = [new("Environment", VaultFieldType.Text, "Production")],
        };
        await session.CreateItemAsync(loginDraft, token);
        var id = server.Created;
        await session.SyncAsync(token);

        // 2. Convert Login (1) -> Secure Note (2).
        var readLogin = session.ReadEditDraft(id)!;
        Check(readLogin.Type == 1, "Expected initial type 1.");
        var toNote = readLogin with
        {
            Type = 2,
            Fields = new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["name"] = "Converted Note",
                ["notes"] = readLogin.Fields["notes"],
            },
            Websites = null,
            CustomFields = readLogin.CustomFields,
        };
        await session.UpdateItemAsync(toNote, token);
        Check(server.LastWrite!["type"]!.GetValue<int>() == 2, "Payload type should be 2.");
        Check(server.LastWrite!["login"] is null, "Old login section should be removed.");
        Check(server.LastWrite!["secureNote"]?["type"]?.GetValue<int>() == 0, "secureNote.type must be 0.");
        await session.SyncAsync(token);

        var readNote = session.ReadEditDraft(id)!;
        Check(readNote.Type == 2
            && readNote.Fields["name"] == "Converted Note"
            && readNote.Fields["notes"] == "Important preserved notes"
            && readNote.Favorite == true
            && readNote.CustomFields?.Count == 1
            && readNote.CustomFields[0].Value == "Production",
            "Note conversion must preserve name, notes, favorite, and custom fields.");

        // 3. Convert Secure Note (2) -> Login (1).
        var backToLogin = readNote with
        {
            Type = 1,
            Fields = new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["name"] = "Converted Back To Login",
                ["notes"] = readNote.Fields["notes"],
                ["username"] = "bob@example.invalid",
                ["password"] = "NewSecret#5678",
                ["totp"] = "",
            },
            Websites = [new("https://converted.example.invalid")],
            CustomFields = readNote.CustomFields,
        };
        await session.UpdateItemAsync(backToLogin, token);
        Check(server.LastWrite!["type"]!.GetValue<int>() == 1, "Payload type should be 1.");
        Check(server.LastWrite!["secureNote"] is null, "Old secureNote section should be removed.");
        Check(server.LastWrite!["login"]?["passwordRevisionDate"] is not null, "passwordRevisionDate should be set on new password.");
        await session.SyncAsync(token);

        var readBack = session.ReadEditDraft(id)!;
        Check(readBack.Type == 1
            && readBack.Fields["username"] == "bob@example.invalid"
            && readBack.Fields["password"] == "NewSecret#5678"
            && readBack.Websites?.Count == 1
            && readBack.Websites[0].Address == "https://converted.example.invalid",
            "Login conversion must encrypt username, password, and websites.");

        // 4. Convert Login (1) -> SSH Key (5) with a newly generated key pair.
        var generatedKey = VaultSshKey.Generate();
        var toSsh = readBack with
        {
            Type = 5,
            Fields = new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["name"] = "Converted SSH Key",
                ["notes"] = readBack.Fields["notes"],
                ["privateKey"] = generatedKey.PrivateKey,
                ["publicKey"] = generatedKey.PublicKey,
                ["keyFingerprint"] = generatedKey.Fingerprint,
            },
            Websites = null,
            CustomFields = readBack.CustomFields,
        };
        await session.UpdateItemAsync(toSsh, token);
        Check(server.LastWrite!["type"]!.GetValue<int>() == 5, "Payload type should be 5.");
        Check(server.LastWrite!["login"] is null, "Old login section should be removed on SSH conversion.");
        await session.SyncAsync(token);

        var readSsh = session.ReadEditDraft(id)!;
        Check(readSsh.Type == 5
            && readSsh.Fields["privateKey"] == generatedKey.PrivateKey
            && readSsh.Fields["publicKey"] == generatedKey.PublicKey
            && readSsh.Fields["keyFingerprint"] == generatedKey.Fingerprint,
            "SSH key conversion must encrypt and preserve privateKey, publicKey, and keyFingerprint.");

        // 5. Guard: Login with an existing passkey cannot change type until passkey is removed.
        var passkeyLogin = VaultSession.NewDraft(1) with
        {
            Fields = new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["name"] = "Passkey Protected Login",
                ["notes"] = "",
                ["username"] = "pk@example.invalid",
                ["password"] = "Pass#9999",
                ["totp"] = "",
            },
            Websites = [new("https://passkey.example.invalid")],
        };
        await session.CreateItemAsync(passkeyLogin, token);
        var pkId = server.Created;
        var pkItemKey = BitwardenCrypto.Decrypt(server.LastWrite!["key"]!.GetValue<string>(), server.UserKey);
        try
        {
            server.Cipher(pkId)["login"]!["fido2Credentials"] = new JsonArray((JsonNode)new JsonObject
            {
                ["credentialId"] = BitwardenCrypto.EncryptMessage("cred-1"u8, pkItemKey),
                ["rpId"] = BitwardenCrypto.EncryptMessage("passkey.example.invalid"u8, pkItemKey),
                ["userName"] = BitwardenCrypto.EncryptMessage("pk@example.invalid"u8, pkItemKey),
            });
        }
        finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(pkItemKey); }
        await session.SyncAsync(token);

        var pkDraft = session.ReadEditDraft(pkId)!;
        var blocked = false;
        try
        {
            await session.UpdateItemAsync(pkDraft with
            {
                Type = 2,
                Fields = new Dictionary<string, string>(StringComparer.Ordinal) { ["name"] = pkDraft.Fields["name"], ["notes"] = "" },
                Websites = null,
            }, token);
        }
        catch (VaultInputException) { blocked = true; }
        Check(blocked, "Converting a login with existing passkeys must be rejected.");

        // 6. Guard: Hidden-password restricted organization item cannot change type.
        var orgLogin = VaultSession.NewDraft(1, organization: server.Organization, collections: [server.Collection]) with
        {
            Fields = new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["name"] = "Restricted Org Login",
                ["notes"] = "",
                ["username"] = "org@example.invalid",
                ["password"] = "OrgSecret#1",
                ["totp"] = "",
            },
            Websites = [new("https://org.example.invalid")],
        };
        await session.CreateItemAsync(orgLogin, token);
        var orgId = server.Created;
        server.Cipher(orgId)["viewPassword"] = false;
        server.Cipher(orgId)["edit"] = true;
        await session.SyncAsync(token);

        var hiddenDraft = session.ReadEditDraft(orgId)!;
        Check(hiddenDraft.SecretsHidden, "Expected SecretsHidden on viewPassword=false org item.");
        var hiddenBlocked = false;
        try
        {
            await session.UpdateItemAsync(hiddenDraft with
            {
                Type = 2,
                Fields = new Dictionary<string, string>(StringComparer.Ordinal) { ["name"] = hiddenDraft.Fields["name"], ["notes"] = "" },
                Websites = null,
            }, token);
        }
        catch (VaultInputException) { hiddenBlocked = true; }
        Check(hiddenBlocked, "Converting a hidden-password organization item must be rejected.");
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }
}

internal static partial class V2SignInChecks
{
    internal static async Task VerifyItemTypeConversionV2Async()
    {
        using var unlock = Fixture("v2-master-unlock");
        using var state = Fixture("v2-account-state");
        using var blob = Fixture("v2-cipher-blobs");
        using var server = new V2Server(unlock.RootElement, state.RootElement, blob.RootElement);
        using var http = new HttpClient(server);
        var client = new BitwardenClient(http);
        var account = new AccountProfile(Guid.NewGuid(), V2Server.Email, AccountServer.SelfHosted, "https://v2-sign-in.invalid");
        var password = unlock.RootElement.Text("password")!;
        using var session = await client.SignInAsync(account, password, Guid.NewGuid(), null, CancellationToken.None);
        var token = CancellationToken.None;

        // 1. Create a V2 Secure Note and convert it to a V2 Login.
        var noteId = await session.CreateItemWithIdAsync(VaultSession.NewDraft(2) with
        {
            Fields = new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["name"] = "V2 Convertible Note",
                ["notes"] = "Preserved V2 note body",
            },
            CustomFields = [new("Tag", VaultFieldType.Text, "V2")],
        }, token);
        await session.SyncAsync(token);

        var noteDraft = session.ReadEditDraft(noteId)!;
        Assert(noteDraft.Type == 2, "Expected V2 note type 2.");
        await session.UpdateItemAsync(noteDraft with
        {
            Type = 1,
            Fields = new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["name"] = "V2 Converted Login",
                ["notes"] = noteDraft.Fields["notes"],
                ["username"] = "v2user@example.invalid",
                ["password"] = "V2Secret#2026",
                ["totp"] = "",
            },
            Websites = [new("https://v2.example.invalid")],
            CustomFields = noteDraft.CustomFields,
        }, token);
        await session.SyncAsync(token);

        var loginDraft = session.ReadEditDraft(noteId)!;
        Assert(loginDraft.Type == 1
            && loginDraft.Fields["username"] == "v2user@example.invalid"
            && loginDraft.Fields["password"] == "V2Secret#2026"
            && loginDraft.Fields["notes"] == "Preserved V2 note body"
            && loginDraft.Websites?.Count == 1
            && loginDraft.Websites[0].Address == "https://v2.example.invalid"
            && loginDraft.CustomFields?.Count == 1
            && loginDraft.CustomFields[0].Value == "V2",
            "V2 Secure Note -> Login conversion must preserve notes/custom fields and round-trip login fields.");

        // 2. Convert V2 Login -> V2 SSH Key.
        var sshKey = VaultSshKey.Generate();
        await session.UpdateItemAsync(loginDraft with
        {
            Type = 5,
            Fields = new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["name"] = "V2 Converted SSH",
                ["notes"] = loginDraft.Fields["notes"],
                ["privateKey"] = sshKey.PrivateKey,
                ["publicKey"] = sshKey.PublicKey,
                ["keyFingerprint"] = sshKey.Fingerprint,
            },
            Websites = null,
            CustomFields = loginDraft.CustomFields,
        }, token);
        await session.SyncAsync(token);

        var sshDraft = session.ReadEditDraft(noteId)!;
        Assert(sshDraft.Type == 5
            && sshDraft.Fields["privateKey"] == sshKey.PrivateKey
            && sshDraft.Fields["publicKey"] == sshKey.PublicKey
            && sshDraft.Fields["keyFingerprint"] == sshKey.Fingerprint,
            "V2 Login -> SSH Key conversion must persist new key pair cleanly.");

        // 3. Guard: V2 Login with existing passkey ("V2 fixture login") must reject type conversion.
        var pkItem = session.ReadItems().Items.Single(item => item.Name == "V2 fixture login");
        var pkDraft = session.ReadEditDraft(pkItem.Id)!;
        var blocked = false;
        try
        {
            await session.UpdateItemAsync(pkDraft with
            {
                Type = 2,
                Fields = new Dictionary<string, string>(StringComparer.Ordinal)
                {
                    ["name"] = pkDraft.Fields["name"],
                    ["notes"] = "",
                },
                Websites = null,
            }, token);
        }
        catch (VaultInputException) { blocked = true; }
        Assert(blocked, "V2 login with existing passkeys must reject type conversion.");
    }
}
