using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Arcwarden.Core;

internal static class DeviceSignInChecks
{
    private const string Email = "fixture@example.invalid";
    private const string Password = "synthetic master password";
    private static readonly AccountProfile Profile =
        new(Guid.NewGuid(), Email, AccountServer.SelfHosted, "https://device-signin.invalid/tenant");

    internal static async Task RunAsync()
    {
        using var server = new Fixture();
        using var http = new HttpClient(server);
        var api = new BitwardenClient(http);
        var device = server.Device;
        var none = CancellationToken.None;
        server.Recognized = false;
        await Expect(() => api.StartDeviceSignInAsync(Profile, device, none), BitwardenProblem.UnknownLoginDevice);
        Check(server.Requests == 0, "An unrecognized device never creates an approval request.");
        server.Recognized = true;

        using (var canceled = await api.StartDeviceSignInAsync(Profile, device, none))
        {
            using var stop = new CancellationTokenSource();
            stop.Cancel();
            try
            {
                await api.WaitForDeviceApprovalAsync(canceled, stop.Token, TimeSpan.Zero);
                throw new InvalidOperationException("A canceled attempt reached the server.");
            }
            catch (OperationCanceledException) { }
            Check(server.Polls == 0, "Canceled waits leave no active poll.");
        }
        using (var expired = await api.StartDeviceSignInAsync(Profile, device, none))
        {
            server.Expired = true;
            await Expect(() => api.WaitForDeviceApprovalAsync(expired, none, TimeSpan.Zero), BitwardenProblem.DeviceLoginExpired);
            server.Expired = false;
            server.BadRequestMessage = "AuthRequest doesn't exist";
            await Expect(() => api.WaitForDeviceApprovalAsync(expired, none, TimeSpan.Zero), BitwardenProblem.DeviceLoginExpired);
            server.BadRequestMessage = "Unrelated failure";
            try
            {
                await api.WaitForDeviceApprovalAsync(expired, none, TimeSpan.Zero);
                throw new InvalidOperationException("An unrelated bad request was accepted.");
            }
            catch (HttpRequestException error) when (error.StatusCode == HttpStatusCode.BadRequest) { }
            server.BadRequestMessage = null;
        }

        await RunFlowAsync(false);
        await RunFlowAsync(true);
        async Task RunFlowAsync(bool v2)
        {
            server.Configure(v2);
            using var attempt = await api.StartDeviceSignInAsync(Profile, device, none);
            Check(attempt.Fingerprint(AccountFingerprintChecks.Words).Split('-').Length == 5,
                "Fingerprints are derived from the request's public key.");
            await Expect(() => api.SignInWithDeviceAsync(Profile, attempt, null, none), BitwardenProblem.InvalidServerResponse);
            if (v2)
            {
                using var signal = new DeviceApprovalSignal();
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(6));
                var wait = api.WaitForDeviceApprovalAsync(attempt, timeout.Token, TimeSpan.FromMinutes(1), signal);
                signal.SetConnected(true);
                while (Volatile.Read(ref server.Polls) == 0) await Task.Delay(10, timeout.Token);
                signal.Pulse();
                await wait;
            }
            else await api.WaitForDeviceApprovalAsync(attempt, none, TimeSpan.Zero);
            Check(server.Polls == 2, "An unanswered false response remains pending until approval.");
            await Expect(() => api.SignInWithDeviceAsync(Profile with { Email = "other@example.invalid" }, attempt, null, none),
                BitwardenProblem.InvalidServerResponse);
            await Expect(() => api.SignInWithDeviceAsync(Profile, attempt, null, none), BitwardenProblem.TwoFactorRequired);
            Check(server.Syncs == 0, "No vault sync until server-required MFA is satisfied.");
            await api.RequestDeviceSignInVerificationEmailAsync(attempt, none);
            Check(server.EmailRequests == 1, "The email code request is bound to this approved request and device.");
            using var session = await api.SignInWithDeviceAsync(Profile, attempt, new("123456", 1) { RememberDevice = true }, none);
            Check(session.IsUnlocked && session.AccountSecurityVersion == (v2 ? 2UL : 0UL) &&
                await session.VerifyMasterPasswordAsync(Password, none),
                "Approved credentials unlock the correct vault and retain the master-password re-prompt.");
        }

        Console.WriteLine("PASS: device sign-in fingerprint, known-device gate, cancellation, expiry, two-step email, distinct account binding, legacy and V2 unlock.");
    }

    private static async Task Expect(Func<Task> work, BitwardenProblem problem)
    {
        try { await work(); }
        catch (BitwardenException error) when (error.Problem == problem) { return; }
        throw new InvalidOperationException($"Expected {problem}.");
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    private sealed class Fixture : HttpMessageHandler
    {
        private readonly Guid _user = Guid.NewGuid();
        private Guid _request;
        private string _code = "";
        private string _publicKey = "";
        private byte[] _key = [];
        private string _wrapped = "";
        private JsonObject? _accountKeys;
        internal Guid Device { get; } = Guid.NewGuid();
        internal bool Recognized = true;
        internal bool Expired;
        internal string? BadRequestMessage;
        internal int Requests;
        internal int Polls;
        internal int Syncs;
        internal int EmailRequests;

        internal void Configure(bool v2)
        {
            CryptographicOperations.ZeroMemory(_key);
            _key = v2 ? BitwardenCoseCrypto.CreateAccountKey() : RandomNumberGenerator.GetBytes(64);
            _accountKeys = v2 ? BitwardenV2AccountState.CreateRegistrationKeys(_key) : null;
            var master = Rfc2898DeriveBytes.Pbkdf2(Password, Encoding.UTF8.GetBytes(Email), 5000, HashAlgorithmName.SHA256, 32);
            try { _wrapped = BitwardenCrypto.WrapUserKey(_key, master); }
            finally { CryptographicOperations.ZeroMemory(master); }
            Syncs = 0;
            EmailRequests = 0;
        }

        private JsonObject Unlock()
        {
            var data = new JsonObject
            {
                ["masterKeyEncryptedUserKey"] = _wrapped,
                ["salt"] = Email,
                ["kdf"] = new JsonObject { ["kdfType"] = 0, ["iterations"] = 5000 },
            };
            if (_accountKeys is not null) data["containedKeyId"] = BitwardenCoseCrypto.KeyId(_key);
            return data;
        }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellation)
        {
            var uri = request.RequestUri!;
            Check(uri.Host == "device-signin.invalid", "All fixtures are intercepted locally.");
            switch (uri.AbsolutePath)
            {
                case "/tenant/api/devices/knowndevice":
                    Check(request.Headers.GetValues("X-Device-Identifier").Single() == Device.ToString("D") &&
                        request.Headers.GetValues("X-Request-Email").Single() == Base64Url.EncodeToString(Encoding.UTF8.GetBytes(Email)) &&
                        request.Headers.Authorization is null, "Known-device lookup uses the expected identity headers.");
                    return Json(Recognized.ToString().ToLowerInvariant());
                case "/tenant/api/auth-requests":
                    Check(request.Method == HttpMethod.Post && request.Headers.CacheControl?.NoStore == true &&
                        request.Headers.GetValues("Device-Type").Single() == "6", "Expected a Windows login request.");
                    var data = await Read(request, cancellation);
                    Check(data.Text("email") == Email && data.Text("deviceIdentifier") == Device.ToString("D") && data.Number("type") == 0,
                        "The approval request identifies the same device and account.");
                    _code = data.Text("accessCode")!;
                    Check(_code.Length >= 25 && _code.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_'),
                        "A fresh access code is safe to encode in the official poll endpoint.");
                    _publicKey = data.Text("publicKey")!;
                    _request = Guid.NewGuid();
                    Requests++;
                    Polls = 0;
                    return Reply(Response(false));
                case "/tenant/api/two-factor/send-email-login":
                    var email = await Read(request, cancellation);
                    Check(email.Text("authRequestId") == _request.ToString("D") &&
                        email.Text("authRequestAccessCode") == _code && email.Text("masterPasswordHash") is null &&
                        email.Text("deviceIdentifier") == Device.ToString("D"), "Email MFA uses only device approval credentials.");
                    EmailRequests++;
                    return new(HttpStatusCode.NoContent);
                case "/tenant/identity/connect/token":
                    var form = await request.Content!.ReadAsStringAsync(cancellation);
                    var fields = form.Split('&').Select(part => part.Split('=', 2)).ToDictionary(pair => pair[0],
                        pair => Uri.UnescapeDataString(pair[1]));
                    Check(fields["authRequest"] == _request.ToString("D") && fields["password"] == _code &&
                        fields["deviceIdentifier"] == Device.ToString("D") && fields["grant_type"] == "password",
                        "The token grant carries the approved request ID, code, and initiating device.");
                    if (!fields.TryGetValue("twoFactorToken", out var code))
                        return Json("""{"twoFactorProviders2":{"1":{"email":"f***@example.invalid"}}}""", HttpStatusCode.BadRequest);
                    Check(code == "123456" && fields["twoFactorProvider"] == "1" && fields["twoFactorRemember"] == "0",
                        "Two-step verification is sent and no password-based remembered token is requested.");
                    return Reply(new JsonObject
                    {
                        ["access_token"] = "synthetic-device-sign-in",
                        ["userDecryptionOptions"] = new JsonObject { ["masterPasswordUnlock"] = Unlock() },
                    });
                case "/tenant/api/sync":
                    Syncs++;
                    return Reply(new JsonObject
                    {
                        ["profile"] = new JsonObject { ["id"] = _user, ["email"] = Email },
                        ["userDecryption"] = new JsonObject
                        {
                            ["masterPasswordUnlock"] = Unlock(),
                            ["userKeyId"] = _accountKeys is null ? null : BitwardenCoseCrypto.KeyId(_key),
                        },
                        ["ciphers"] = new JsonArray(),
                    });
                case "/tenant/api/accounts/keys":
                    return Reply(new JsonObject { ["accountKeys"] = _accountKeys!.DeepClone() });
            }
            Check(uri.AbsolutePath == $"/tenant/api/auth-requests/{_request:D}/response" &&
                uri.Query == "?code=" + _code && request.Headers.Authorization is null, "Only the current request gets polled.");
            Polls++;
            if (Expired) return new(HttpStatusCode.NotFound);
            if (BadRequestMessage is { } message)
                return Json(new JsonObject { ["object"] = "error", ["message"] = message }.ToJsonString(), HttpStatusCode.BadRequest);
            return Reply(Response(Polls > 1));
        }

        private JsonObject Response(bool approved)
        {
            var response = new JsonObject
            {
                ["id"] = _request,
                ["publicKey"] = _publicKey,
                ["requestApproved"] = approved,
                ["responseDate"] = approved ? DateTimeOffset.UtcNow.ToString("O") : null,
            };
            if (approved)
            {
                using var rsa = RSA.Create();
                rsa.ImportSubjectPublicKeyInfo(Convert.FromBase64String(_publicKey), out _);
                response["key"] = "4." + Convert.ToBase64String(rsa.Encrypt(_key, RSAEncryptionPadding.OaepSHA1));
            }
            return response;
        }

        private static async Task<JsonElement> Read(HttpRequestMessage request, CancellationToken cancellation)
        {
            using var json = JsonDocument.Parse(await request.Content!.ReadAsStringAsync(cancellation));
            return json.RootElement.Clone();
        }

        private static HttpResponseMessage Reply(JsonObject body) => Json(body.ToJsonString());
        private static HttpResponseMessage Json(string value, HttpStatusCode code = HttpStatusCode.OK) =>
            new(code) { Content = new StringContent(value, Encoding.UTF8, "application/json") };

        protected override void Dispose(bool disposing)
        {
            if (disposing) CryptographicOperations.ZeroMemory(_key);
            base.Dispose(disposing);
        }
    }
}
