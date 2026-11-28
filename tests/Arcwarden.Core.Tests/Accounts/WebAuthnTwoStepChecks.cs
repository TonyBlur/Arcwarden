using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Arcwarden.Core;

internal static class WebAuthnTwoStepChecks
{
    internal const string Credential = "AQIDBA";
    private const string Challenge = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

    internal static string Options(string rpId = "vault.fixture.invalid") => $$"""
        {"rpId":"{{rpId}}","challenge":"{{Challenge}}","allowCredentials":[{"type":"public-key","id":"{{Credential}}"}],
         "timeout":60000,"userVerification":"required"}
        """;

    internal static VerificationCode SyntheticResponse(WebAuthnRequest options, bool appId = false) =>
        options.CreateResponse(Base64Url.DecodeFromChars(Credential), AuthenticatorData(appId ? options.AppId! : options.RelyingPartyId),
            [0x30, 0x01, 0x02], null, appId);

    internal static void Run()
    {
        var account = new AccountProfile(Guid.NewGuid(), "webauthn@example.invalid", AccountServer.SelfHosted, "https://identity.fixture.invalid")
        {
            Endpoints = new(WebVault: "https://vault.fixture.invalid:8443/instance", Identity: "https://identity.fixture.invalid"),
        };
        var json = Options().Replace("\"timeout\":60000", "\"timeout\":-1", StringComparison.Ordinal);
        var direct = Parse(json) ?? throw new InvalidOperationException("Valid WebAuthn challenge was rejected");
        Check(direct.TimeoutMilliseconds == 60_000 && direct.UserVerification == 1, "Default timeout and required verification");
        using var client = JsonDocument.Parse(direct.ClientData);
        Check(client.RootElement.Text("origin") == "https://vault.fixture.invalid:8443"
            && client.RootElement.Text("challenge") == Challenge && client.RootElement.Text("type") == "webauthn.get"
            && client.RootElement.Field("crossOrigin").ValueKind == JsonValueKind.False,
            "Signed client data uses the configured HTTPS origin and original challenge bytes");

        var appId = "https://vault.fixture.invalid:8443/instance/app-id.json";
        var inner = JsonNode.Parse(json)!.AsObject();
        inner["extensions"] = new JsonObject { ["appid"] = appId };
        var withExtension = JsonSerializer.SerializeToElement(new JsonObject { ["publicKey"] = inner });
        var wrapped = WebAuthnRequest.Parse(account, withExtension)!;
        var signed = SyntheticResponse(wrapped, appId: true);
        using var token = JsonDocument.Parse(signed.Value);
        Check(signed.Provider == 7 && token.RootElement.Text("id") == Credential && token.RootElement.Text("rawId") == Credential
            && token.RootElement.Object("extensions").Field("appid").GetBoolean()
            && token.RootElement.Object("clientExtensionResults").Field("appid").GetBoolean()
            && Base64Url.DecodeFromChars(token.RootElement.Object("response").Text("clientDataJSON")!).AsSpan().SequenceEqual(wrapped.ClientData),
            "Provider 7 serializes the assertion and legacy AppID result for both server APIs");

        var us = new AccountProfile(Guid.NewGuid(), "webauthn@example.invalid", AccountServer.UnitedStates, "https://vault.bitwarden.com");
        var eu = us with { Server = AccountServer.Europe, ServerUrl = "https://vault.bitwarden.eu" };
        Check(WebAuthnRequest.Parse(us, JsonElement.Parse(Options("vault.bitwarden.com"))) is not null
            && WebAuthnRequest.Parse(eu, JsonElement.Parse(Options("vault.bitwarden.eu"))) is not null
            && WebAuthnRequest.Parse(eu, JsonElement.Parse(Options("vault.bitwarden.com"))) is null,
            "Cloud regions cannot use one another's relying parties");

        foreach (var invalid in new[]
        {
            Options("identity.fixture.invalid"),
            Options("fixture.invalid"),
            Options("vault.fixture.invalid.lookalike.invalid"),
            Options("vault.fixture.invalid:8443"),
            json.Replace(Challenge, "bad!", StringComparison.Ordinal),
            json.Replace(Credential, "not!base64", StringComparison.Ordinal),
            json.Replace("\"public-key\"", "\"unsupported\"", StringComparison.Ordinal),
            json.Replace("\"required\"", "1", StringComparison.Ordinal),
            withExtension.GetRawText().Replace(appId, "https://identity.fixture.invalid/app-id.json", StringComparison.Ordinal),
            """{"rpId":"vault.fixture.invalid","challenge":"AAECAwQFBgcICQoLDA0ODw","allowCredentials":[]}""",
        }) Check(Parse(invalid) is null, "Malformed or out-of-scope challenges never open a security-key prompt");
        Check(Parse(JsonSerializer.Serialize(json)) is not null, "Server string-wrapped assertion options are accepted");
        Reject(() => direct.CreateResponse([0xff], AuthenticatorData(direct.RelyingPartyId), [1], null, false));
        Reject(() => direct.CreateResponse(direct.CredentialIds[0], AuthenticatorData("other.invalid"), [1], null, false));
        Reject(() => direct.CreateResponse(direct.CredentialIds[0], AuthenticatorData(direct.RelyingPartyId, 0x01), [1], null, false));
        Reject(() => direct.CreateResponse(direct.CredentialIds[0], AuthenticatorData(direct.RelyingPartyId), [1], null, true));
        Console.WriteLine("PASS: WebAuthn cloud and self-hosted origin checks, challenge formats, credential lists, assertion flags and AppID.");
        return;

        WebAuthnRequest? Parse(string value) => WebAuthnRequest.Parse(account, JsonElement.Parse(value));
    }

    private static byte[] AuthenticatorData(string party, byte flags = 0x05)
    {
        var bytes = new byte[37];
        SHA256.HashData(Encoding.UTF8.GetBytes(party)).CopyTo(bytes, 0);
        bytes[32] = flags;
        return bytes;
    }

    private static void Reject(Action action)
    {
        try { action(); }
        catch (BitwardenException problem) when (problem.Problem == BitwardenProblem.InvalidServerResponse) { return; }
        throw new InvalidOperationException("The synthetic assertion should be rejected");
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }
}
