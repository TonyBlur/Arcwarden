using System.Buffers.Binary;
using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Arcwarden.Core;

internal static class AccountPasskeyChecks
{
    internal static async Task RunAsync()
    {
        using var fixture = new AccountPasskeyFixture();
        using var http = new HttpClient(fixture, disposeHandler: false);
        using var vault = fixture.Open(new BitwardenClient(http));
        var ct = CancellationToken.None;
        var list = await vault.ReadAccountPasskeysAsync(ct);
        Check(list is [{ Name: "Existing fixture", Encryption: AccountPasskeyEncryption.Available }],
            "Account passkeys must retain the server's display name and PRF status.");
        await Expect<BitwardenException>(() => vault.BeginPasskeyEnrollmentAsync("wrong", ct));
        Check(fixture.AttestationRequests == 0, "A wrong master password must not request attestation options.");

        fixture.WrongUser = true;
        await Expect<BitwardenException>(() => vault.BeginPasskeyEnrollmentAsync(AccountPasskeyFixture.Password, ct));
        fixture.WrongUser = false;
        fixture.ForeignRp = true;
        await Expect<BitwardenException>(() => vault.BeginPasskeyEnrollmentAsync(AccountPasskeyFixture.Password, ct));
        fixture.ForeignRp = false;
        fixture.NoVerification = true;
        await Expect<BitwardenException>(() => vault.BeginPasskeyEnrollmentAsync(AccountPasskeyFixture.Password, ct));
        fixture.NoVerification = false;

        var attempt = await vault.BeginPasskeyEnrollmentAsync(AccountPasskeyFixture.Password, ct);
        var request = attempt.Request;
        var ceremony = JsonElement.Parse(request.ClientData);
        Check(ceremony.Text("origin") == AccountPasskeyFixture.Origin && ceremony.Text("type") == "webauthn.create"
            && request.Algorithms.SequenceEqual([-7, -257]) && request.ExcludedCredentials.Length == 1,
            "The ceremony must use the configured site, registered exclusion, and server algorithms.");
        var id = RandomNumberGenerator.GetBytes(32);
        var authData = AccountPasskeyFixture.AuthData(id, request.Origin.IdnHost);
        authData[32] = 0x41;
        await Expect<BitwardenException>(() => Task.FromResult(request.CreateAttestation(id, authData, [9], false, 0)));
        authData[32] = 0x45;
        authData[55] ^= 1;
        await Expect<BitwardenException>(() => Task.FromResult(request.CreateAttestation(id, authData, [9], false, 0)));
        authData[55] ^= 1;
        var attestation = request.CreateAttestation(id, authData, [9], false, 16);
        var saved = await vault.FinishPasskeyEnrollmentAsync(attempt, attestation, "Login only", null, null, ct);
        Check(saved.Name == "Login only" && saved.Encryption == AccountPasskeyEncryption.Unsupported && fixture.Saves == 1
            && fixture.LastWrite.Field("encryptedUserKey").ValueKind == JsonValueKind.Undefined
            && fixture.LastWrite.Object("deviceResponse").Object("response").Array("transports").Single().GetString() == "internal",
            "Login-only enrollment must not send an encryption envelope.");
        await Expect<VaultInputException>(() => vault.FinishPasskeyEnrollmentAsync(attempt, attestation, "Replay", null, null, ct));
        Check(fixture.Saves == 1, "An enrollment may be submitted only once.");

        attempt = await vault.BeginPasskeyEnrollmentAsync(AccountPasskeyFixture.Password, ct);
        attestation = fixture.Attest(attempt.Request, true);
        var prfRequest = vault.GetEnrollmentPrfRequest(attempt, attestation)!;
        var prf = RandomNumberGenerator.GetBytes(32);
        using var output = new WebAuthnAssertion("local assertion is never sent", prf, prfRequest, attestation.CredentialId);
        using var wrong = new WebAuthnAssertion("wrong credential", new byte[32], prfRequest, [1]);
        await Expect<VaultInputException>(() => vault.FinishPasskeyEnrollmentAsync(attempt, attestation, "Encrypted", prfRequest, wrong, ct));
        saved = await vault.FinishPasskeyEnrollmentAsync(attempt, attestation, "Encrypted", prfRequest, output, ct);
        var payload = fixture.LastWrite;
        var opened = BitwardenClient.OpenPasskeyUserKey(payload.Text("encryptedPrivateKey")!, payload.Text("encryptedUserKey")!, prf);
        try
        {
            Check(saved.Encryption == AccountPasskeyEncryption.Enabled && opened.SequenceEqual(fixture.UserKey)
                && !payload.ToString().Contains(Base64Url.EncodeToString(prf), StringComparison.Ordinal)
                && !payload.ToString().Contains(output.Json, StringComparison.Ordinal)
                && !payload.ToString().Contains(AccountPasskeyFixture.Password, StringComparison.Ordinal),
                "The account key must round-trip locally without transmitting the password, raw PRF, or local assertion.");
            var publicKey = BitwardenCrypto.Decrypt(payload.Text("encryptedPublicKey")!, fixture.UserKey);
            using var rsa = RSA.Create();
            rsa.ImportSubjectPublicKeyInfo(publicKey, out var length);
            Check(length == publicKey.Length && rsa.KeySize == 2048, "The saved PRF public key must be wrapped by the account key.");
        }
        finally { CryptographicOperations.ZeroMemory(opened); }

        attempt = await vault.BeginPasskeyEnrollmentAsync(AccountPasskeyFixture.Password, ct);
        attestation = fixture.Attest(attempt.Request, false);
        fixture.LoseSaveReply = true;
        await Expect<PasskeyEnrollmentUnconfirmedException>(() =>
            vault.FinishPasskeyEnrollmentAsync(attempt, attestation, "Unconfirmed", null, null, ct));
        await Expect<VaultInputException>(() => vault.FinishPasskeyEnrollmentAsync(attempt, attestation, "Retry", null, null, ct));
        Check(fixture.Saves == 3 && (await vault.ReadAccountPasskeysAsync(ct)).Any(row => row.Name == "Unconfirmed"),
            "A lost reply must not cause an automatic re-registration.");
        attempt = await vault.BeginPasskeyEnrollmentAsync(AccountPasskeyFixture.Password, ct);
        attestation = fixture.Attest(attempt.Request, false);
        vault.Lock();
        await Expect<BitwardenException>(() => vault.FinishPasskeyEnrollmentAsync(attempt, attestation, "After lock", null, null, ct));
        Check(fixture.Saves == 3, "Locking the vault must invalidate the pending enrollment.");
        Console.WriteLine("PASS: account passkey listing, bound native enrollment, PRF wrapping, stale credentials, and uncertain saves.");
    }

    private static void Check(bool value, string message)
    {
        if (!value) throw new InvalidOperationException(message);
    }

    private static async Task Expect<T>(Func<Task> operation) where T : Exception
    {
        try { await operation(); }
        catch (T) { return; }
        throw new InvalidOperationException($"Expected {typeof(T).Name}.");
    }
}

internal sealed class AccountPasskeyFixture : HttpMessageHandler
{
    internal const string Password = "Synthetic enrollment password";
    internal const string Origin = "https://passkeys.fixture.invalid";
    private const string Email = "enrollment@example.invalid";
    private const string AuthToken = "fixture-access";
    private const string ChallengeToken = "fixture-attestation-token";
    internal readonly Guid UserId = Guid.NewGuid();
    internal byte[] UserKey { get; } = RandomNumberGenerator.GetBytes(64);
    private readonly List<JsonObject> _credentials = [CreateRow("Existing fixture", 1)];
    private readonly byte[] _excluded = RandomNumberGenerator.GetBytes(32);
    internal bool WrongUser { get; set; }
    internal bool ForeignRp { get; set; }
    internal bool NoVerification { get; set; }
    internal bool LoseSaveReply { get; set; }
    internal int AttestationRequests { get; private set; }
    internal int Saves { get; private set; }
    internal JsonElement LastWrite { get; private set; }
    internal AccountProfile Account { get; } = new(Guid.NewGuid(), Email, AccountServer.SelfHosted, Origin)
    {
        Endpoints = new(Api: "https://api.fixture.invalid", Identity: "https://identity.fixture.invalid"),
    };

    internal VaultSession Open(BitwardenClient client)
    {
        var masterKey = Rfc2898DeriveBytes.Pbkdf2(Password, Encoding.UTF8.GetBytes(Email), 6000, HashAlgorithmName.SHA256, 32);
        try
        {
            return new VaultSession(client, Account, AuthToken, null, new VaultSnapshot(UserId, JsonElement.Parse("{}")),
                UserKey.ToArray(), BitwardenCrypto.WrapUserKey(UserKey, masterKey), new KdfParameters(0, 6000, 0, 0, Email));
        }
        finally { CryptographicOperations.ZeroMemory(masterKey); }
    }

    internal static byte[] AuthData(byte[] id, string host)
    {
        var data = new byte[55 + id.Length + 1];
        SHA256.HashData(Encoding.UTF8.GetBytes(host)).CopyTo(data, 0);
        data[32] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(data.AsSpan(53, 2), (ushort)id.Length);
        id.CopyTo(data, 55);
        return data;
    }

    internal PasskeyAttestation Attest(WebAuthnCreationRequest request, bool prf)
    {
        var id = RandomNumberGenerator.GetBytes(32);
        return request.CreateAttestation(id, AuthData(id, request.Origin.IdnHost), [161, 1, 2], prf, 16);
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellation)
    {
        var uri = request.RequestUri!;
        if (uri.Host == "identity.fixture.invalid" && uri.AbsolutePath == "/accounts/prelogin/password" && request.Method == HttpMethod.Post)
            return Reply(new JsonObject { ["kdf"] = 0, ["kdfIterations"] = 6000 });
        if (uri.Host != "api.fixture.invalid" || request.Headers.Authorization?.Parameter != AuthToken)
            throw new InvalidOperationException("Unexpected enrollment destination or access token.");
        if (uri.AbsolutePath == "/sync" && request.Method == HttpMethod.Get)
            return Reply(new JsonObject { ["profile"] = new JsonObject { ["id"] = UserId, ["email"] = Email } });
        if (request.Headers.CacheControl?.NoStore != true)
            throw new InvalidOperationException("Enrollment requests require no-store.");
        if (uri.AbsolutePath == "/webauthn" && request.Method == HttpMethod.Get)
            return Reply(new JsonObject { ["data"] = new JsonArray(_credentials.Select(row => row.DeepClone()).ToArray()) });
        if (request.Method != HttpMethod.Post) return new HttpResponseMessage(HttpStatusCode.NotFound);
        var body = JsonElement.Parse(await request.Content!.ReadAsStringAsync(cancellation));
        if (uri.AbsolutePath == "/webauthn/attestation-options")
        {
            AttestationRequests++;
            var master = Rfc2898DeriveBytes.Pbkdf2(Password, Encoding.UTF8.GetBytes(Email), 6000, HashAlgorithmName.SHA256, 32);
            var hash = Rfc2898DeriveBytes.Pbkdf2(master, Encoding.UTF8.GetBytes(Password), 1, HashAlgorithmName.SHA256, 32);
            try
            {
                if (body.Text("masterPasswordHash") != Convert.ToBase64String(hash) || body.EnumerateObject().Count() != 1)
                    throw new InvalidOperationException("Wrong enrollment proof.");
            }
            finally { CryptographicOperations.ZeroMemory(master); CryptographicOperations.ZeroMemory(hash); }

            return Reply(new JsonObject
            {
                ["token"] = ChallengeToken,
                ["options"] = new JsonObject
                {
                    ["rp"] = new JsonObject { ["id"] = ForeignRp ? "foreign.invalid" : new Uri(Origin).Host },
                    ["user"] = new JsonObject { ["id"] = Base64Url.EncodeToString((WrongUser ? Guid.NewGuid() : UserId).ToByteArray()), ["name"] = Email },
                    ["challenge"] = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32)),
                    ["authenticatorSelection"] = new JsonObject
                    {
                        ["requireResidentKey"] = true, ["userVerification"] = NoVerification ? "preferred" : "required",
                    },
                    ["attestation"] = "none",
                    ["excludeCredentials"] = new JsonArray(new JsonObject { ["type"] = "public-key", ["id"] = Base64Url.EncodeToString(_excluded) }),
                    ["pubKeyCredParams"] = new JsonArray(
                        new JsonObject { ["type"] = "public-key", ["alg"] = -7 }, new JsonObject { ["type"] = "public-key", ["alg"] = -257 }),
                },
            });
        }
        if (uri.AbsolutePath != "/webauthn" || body.Text("token") != ChallengeToken)
            return new HttpResponseMessage(HttpStatusCode.BadRequest);
        Saves++;
        LastWrite = body;
        var encrypted = body.Text("encryptedPrivateKey") is not null;
        var row = CreateRow(body.Text("name")!, encrypted ? 0 : body.Field("supportsPrf").ValueKind == JsonValueKind.True ? 1 : 2);
        _credentials.Add(row);
        if (LoseSaveReply) throw new HttpRequestException("Synthetic committed response loss.");
        return Reply(row);
    }

    private static JsonObject CreateRow(string name, int state) =>
        new() { ["id"] = Guid.NewGuid(), ["name"] = name, ["prfStatus"] = state };

    private static HttpResponseMessage Reply(JsonObject json) =>
        new(HttpStatusCode.OK) { Content = new StringContent(json.ToJsonString(), Encoding.UTF8, "application/json") };
}
