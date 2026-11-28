using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Arcwarden.Core;

internal static class DeviceLoginChecks
{
    internal static async Task RunAsync()
    {
        using var server = new LoginServer();
        using var http = new HttpClient(server);
        using var session = server.Open(http);
        var cancellation = CancellationToken.None;
        var list = await session.ReadDeviceLoginRequestsAsync(cancellation);
        Check(list.Length == 1 && list[0].Id == server.Id, "Expired, answered, admin and malformed requests stay out of the list");
        var request = list[0];
        var devices = await session.ReadAccountDevicesAsync(server.Device, cancellation);
        Check(devices.Length == 4 && devices[0].IsCurrent && devices[0].Id != server.Device.ToString()
            && devices.Count(device => device.IsCurrent) == 1,
            "Device records match the current installation by identifier and keep it first");
        Check(devices[1].Type == 2 && devices[1].PendingRequest == request.Id && devices[1].FirstLogin is not null
            && devices[1].LastActive is not null && devices[2].LastActive is null && devices[2].PendingRequest is null
            && devices[3].Name is null && devices[3].FirstLogin is null,
            "The list retains login metadata and recent requests without assuming older servers report activity");
        server.InvalidDeviceList = true;
        try
        {
            await session.ReadAccountDevicesAsync(server.Device, cancellation);
            throw new InvalidOperationException("Malformed device list accepted");
        }
        catch (BitwardenException error) when (error.Problem == BitwardenProblem.InvalidServerResponse) { }
        server.InvalidDeviceList = false;
        var words = Enumerable.Range(0, 7776).Select(index => index.ToString()).ToArray();
        Check(request.Fingerprint("Example@Example.Invalid", words).Split('-').Length == 5
            && request.Fingerprint("Example@Example.Invalid", words) == request.Fingerprint("example@example.invalid", words)
            && request.Fingerprint("different@example.invalid", words) != request.Fingerprint("example@example.invalid", words),
            "Fingerprint consists of five words, binds to the normalized email and depends on the public key");
        await RejectAsync(() => session.RespondToDeviceLoginAsync(request with { Created = request.Created.AddSeconds(1) },
            server.Device, true, cancellation));
        Check(server.PutCount == 0, "An approval requires the reviewed request to match a fresh authenticated read");
        server.Decision = false;
        await session.RespondToDeviceLoginAsync(request, server.Device, false, cancellation);
        Check(server.PutCount == 1, "Denial sent once without a user key");
        Check((await session.ReadDeviceLoginRequestsAsync(cancellation)).Length == 0, "Answered requests disappear");
        server.Answered = false;
        server.Decision = true;
        await session.RespondToDeviceLoginAsync(request, server.Device, true, cancellation);
        await RejectAsync(() => session.RespondToDeviceLoginAsync(request, server.Device, true, cancellation));
        Check(server.PutCount == 2, "An answered request cannot be approved again");

        server.Answered = false;
        server.OnRead = session.Lock;
        await RejectAsync(() => session.RespondToDeviceLoginAsync(request, server.Device, true, cancellation));
        Check(server.PutCount == 2, "Lock during request revalidation prevents the approval write");
        try
        {
            await session.ReadDeviceLoginRequestsAsync(cancellation);
            throw new InvalidOperationException("Locked session returned login requests");
        }
        catch (BitwardenException error) when (error.Problem == BitwardenProblem.SessionExpired) { }
        var reads = server.DeviceReads;
        try
        {
            await session.ReadAccountDevicesAsync(server.Device, cancellation);
            throw new InvalidOperationException("Locked session returned the device list");
        }
        catch (BitwardenException error) when (error.Problem == BitwardenProblem.SessionExpired) { }
        Check(server.DeviceReads == reads, "The device list does not contact the server while locked");

        using var anotherSession = server.Open(http);
        server.OnDeviceRead = anotherSession.Lock;
        await RejectAsync(() => anotherSession.ReadAccountDevicesAsync(server.Device, cancellation));
        Check(server.DeviceReads == reads + 1, "Locking during a device read discards the result");
        Console.WriteLine("PASS: authenticated device list and metadata, current session, invalid responses, device login fingerprint, key transport, denial and lock races.");
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    private static async Task RejectAsync(Func<Task> operation)
    {
        try { await operation(); }
        catch (VaultInputException) { return; }
        throw new InvalidOperationException("Unsafe device approval was accepted");
    }

    private sealed class LoginServer : HttpMessageHandler
    {
        internal readonly Guid Id = Guid.NewGuid(), Device = Guid.NewGuid();
        internal bool Decision, Answered;
        internal int PutCount;
        internal Action? OnRead;
        internal Action? OnDeviceRead;
        internal int DeviceReads;
        internal bool InvalidDeviceList;
        private readonly RSA _requestKey = RSA.Create(2048);
        private readonly byte[] _userKey = RandomNumberGenerator.GetBytes(64);
        private readonly DateTimeOffset _created = DateTimeOffset.UtcNow.AddMinutes(-1);
        private readonly AccountProfile _account = new(Guid.NewGuid(), "example@example.invalid",
            AccountServer.SelfHosted, "https://device-login.invalid");

        internal VaultSession Open(HttpClient http) => new(new BitwardenClient(http), _account, "synthetic bearer", null,
            new VaultSnapshot(Guid.NewGuid(), JsonSerializer.SerializeToElement(new { })), _userKey.ToArray(), "synthetic envelope");

        private JsonObject Request(DateTimeOffset time, Guid id) => new()
        {
            ["id"] = id,
            ["creationDate"] = time.ToString("O"),
            ["publicKey"] = Convert.ToBase64String(_requestKey.ExportSubjectPublicKeyInfo()),
            ["requestDeviceType"] = "Chrome Extension",
            ["requestIpAddress"] = "192.0.2.5",
            ["responseDate"] = Answered ? DateTimeOffset.UtcNow.ToString("O") : null,
            ["requestApproved"] = Answered ? Decision : null,
        };

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Check(request.RequestUri?.Host == "device-login.invalid"
                && request.Headers.Authorization?.ToString() == "Bearer synthetic bearer",
                "Device request operations must use the current account's authenticated API");
            var path = request.RequestUri!.AbsolutePath;
            if (path == "/api/devices")
            {
                Check(request.Method == HttpMethod.Get && request.Content is null, "Device history uses an authenticated read");
                DeviceReads++;
                OnDeviceRead?.Invoke();
                if (InvalidDeviceList) return Json(new JsonObject { ["data"] = new JsonObject() });
                var current = new JsonObject
                {
                    ["id"] = "current-record", ["identifier"] = Device, ["type"] = 6,
                    ["creationDate"] = _created.AddDays(-6).ToString("O"),
                };
                var extension = new JsonObject
                {
                    ["id"] = Guid.NewGuid(), ["identifier"] = Guid.NewGuid(), ["name"] = "Chrome",
                    ["type"] = 2, ["creationDate"] = _created.AddDays(-10).ToString("O"),
                    ["lastActivityDate"] = _created.ToString("O"),
                    ["devicePendingAuthRequest"] = new JsonObject { ["id"] = Id, ["creationDate"] = _created.ToString("O") },
                };
                var older = new JsonObject
                {
                    ["id"] = "older-record", ["identifier"] = Guid.NewGuid(), ["type"] = 1,
                    ["creationDate"] = _created.AddDays(-20).ToString("O"),
                    ["devicePendingAuthRequest"] = new JsonObject { ["id"] = Id, ["creationDate"] = _created.AddMinutes(-20).ToString("O") },
                };
                var unknown = new JsonObject
                {
                    ["id"] = "future-record", ["type"] = 100, ["name"] = "Unsafe\u202e label",
                    ["creationDate"] = _created.AddDays(30).ToString("O"),
                };
                return Json(new JsonObject
                {
                    ["data"] = new JsonArray(older, extension, unknown, current, extension.DeepClone(),
                        new JsonObject { ["id"] = "" }),
                });
            }
            if (path == "/api/auth-requests" && request.Method == HttpMethod.Get)
            {
                var old = Request(_created.AddMinutes(-16), Guid.NewGuid());
                var admin = Request(_created, Guid.NewGuid()); admin["type"] = 2;
                var broken = Request(_created, Guid.NewGuid()); broken["publicKey"] = "invalid";
                return Json(new JsonObject { ["data"] = new JsonArray(Request(_created, Id), old, admin, broken) });
            }
            Check(path == $"/api/auth-requests/{Id:D}", "Only the reviewed request ID may be submitted");
            if (request.Method == HttpMethod.Get)
            {
                OnRead?.Invoke();
                return Json(Request(_created, Id));
            }
            Check(request.Method == HttpMethod.Put && !Answered, "Invalid or replayed decision");
            var body = JsonNode.Parse(await request.Content!.ReadAsStringAsync(cancellationToken))!.AsObject();
            Check(body["deviceIdentifier"]!.ToString() == Device.ToString() && body["requestApproved"]!.GetValue<bool>() == Decision
                && body["masterPasswordHash"] is null, "Decision must identify the approving device without sending a password hash");
            var key = body["key"]!.GetValue<string>();
            Check(key.StartsWith("4."), "The response must use a Bitwarden RSA-OAEP SHA-1 envelope");
            var decrypted = _requestKey.Decrypt(Convert.FromBase64String(key[2..]), RSAEncryptionPadding.OaepSHA1);
            try
            {
                Check(Decision ? CryptographicOperations.FixedTimeEquals(decrypted, _userKey) : decrypted.Length == 0,
                    "Only a confirmed login shares the key with the fingerprinted device");
            }
            finally { CryptographicOperations.ZeroMemory(decrypted); }
            Answered = true;
            PutCount++;
            return new(HttpStatusCode.NoContent);
        }

        private static HttpResponseMessage Json(JsonNode value) => new(HttpStatusCode.OK)
        { Content = new StringContent(value.ToJsonString(), Encoding.UTF8, "application/json") };

        protected override void Dispose(bool disposing)
        {
            if (disposing) { _requestKey.Dispose(); CryptographicOperations.ZeroMemory(_userKey); }
            base.Dispose(disposing);
        }
    }
}
