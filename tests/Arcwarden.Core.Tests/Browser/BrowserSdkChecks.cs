using System.Buffers.Binary;
using System.Formats.Cbor;
using System.Security.Cryptography;
using System.Text.Json;
using Arcwarden.Core;

internal static class BrowserSdkChecks
{
    private const string RequestTopic = "RpcRequestMessage";
    private const string ResponseTopic = "RpcResponseMessage:";
    private const string Suite = "Noise_NN_P256_AESGCM_SHA256";
    private const string Renderer = "DesktopRenderer";

    public static async Task RunAsync()
    {
        var keys = new[] { RandomNumberGenerator.GetBytes(32), RandomNumberGenerator.GetBytes(64), BrowserUnlockChecks.V2FixtureKey() };
        try
        {
            foreach (var key in keys) await CheckAsync(key, acceptsKey: true);
            await CheckAsync(new byte[keys[^1].Length], acceptsKey: false);
        }
        finally
        {
            foreach (var key in keys) CryptographicOperations.ZeroMemory(key);
        }
        Console.WriteLine("PASS: SDK browser Noise handshake, legacy and V2 keys, malformed keys, account isolation, cancellation, invalid tags, replay and re-handshake.");
    }

    private static async Task CheckAsync(byte[] key, bool acceptsKey)
    {
        var user = Guid.NewGuid();
        var other = Guid.NewGuid();
        var calls = 0;
        var denied = true;
        byte[]? issued = null;
        using var cancelled = new CancellationTokenSource();
        var availability = 0;
        Task<int> Status(Guid id, CancellationToken _) => Task.FromResult(id == user ? availability : -1);
        Task<bool> Authenticate(CancellationToken _) => Task.FromResult(true);
        Task<byte[]?> Unlock(Guid id, CancellationToken token)
        {
            Assert(id == user, "Unlock only receives the matching account");
            calls++;
            issued = denied ? null : key.ToArray();
            if (token == cancelled.Token) cancelled.Cancel();
            return Task.FromResult(issued);
        }
        BrowserUnlockConnection Connect() => new(new(Status, (_, token) => Authenticate(token), Unlock),
            new(Status, Authenticate, Unlock, "1.2.3"));
        using var connection = Connect();
        using var client = new Initiator();
        var handshake = client.Start();
        Assert(await connection.ReplyAsync(Envelope(handshake, destination: "DesktopMain"), default) is null,
            "SDK traffic must target the renderer");
        Assert(await connection.ReplyAsync(Envelope([0xff]), default) is null, "Malformed CBOR is ignored");
        client.Finish(ReadReply(await connection.ReplyAsync(Envelope(handshake), default), null));

        async Task<JsonElement> Call(string kind, object? argument)
        {
            var id = Guid.NewGuid().ToString("D");
            var packet = client.Request(kind, id, argument);
            var response = await connection.ReplyAsync(packet, default);
            using var clear = JsonDocument.Parse(client.Open(ReadReply(response, ResponseTopic + id)));
            var rpc = clear.RootElement;
            Assert(rpc.GetProperty("request_id").GetString() == id && rpc.GetProperty("request_type").GetString() == kind,
                "The encrypted response correlates to its request");
            return rpc.GetProperty("result").GetProperty("Ok").Clone();
        }

        Assert((await Call("DiscoverRequest", null)).GetProperty("version").GetString() == "1.2.3", "Discover version");
        Assert((await Call("GetBiometricsStatus", new { user_id = user })).GetString() == "Available", "Matching account");
        Assert((await Call("GetBiometricsStatus", new { user_id = other })).GetString() == "NotEnabled", "Unknown account");
        availability = 1;
        Assert((await Call("GetBiometricsStatus", new { user_id = user })).GetString() == "UnlockNeeded",
            "An SDK client can fall back immediately when the desktop vault is locked");
        Assert((await Call("UnlockBiometrics", new { user_id = user })).GetProperty("user_key").ValueKind == JsonValueKind.Null
            && calls == 0, "A locked SDK session cannot initiate Hello or return a key");
        availability = 0;
        Assert((await Call("AuthenticateBiometrics", null)).GetBoolean(), "UV returns a boolean");
        Assert((await Call("UnlockBiometrics", new { user_id = other })).GetProperty("user_key").ValueKind == JsonValueKind.Null
            && calls == 0, "Wrong account cannot initiate the unlock prompt");
        Assert((await Call("UnlockBiometrics", new { user_id = user })).GetProperty("user_key").ValueKind == JsonValueKind.Null
            && calls == 1, "Declined approval returns no key");
        denied = false;
        var responseKey = (await Call("UnlockBiometrics", new { user_id = user })).GetProperty("user_key");
        Assert((acceptsKey ? responseKey.GetBytesFromBase64().SequenceEqual(key) : responseKey.ValueKind == JsonValueKind.Null)
            && calls == 2 && issued!.All(value => value == 0), "Only an approved, supported key can be returned in the encrypted response");

        var id = Guid.NewGuid().ToString("D");
        var request = client.Request("UnlockBiometrics", id, new { user_id = user });
        var tampered = client.RepeatLast(tamper: true);
        Assert(await connection.ReplyAsync(tampered, default) is null && calls == 2, "Tampered ciphertext cannot prompt");
        Assert(await connection.ReplyAsync(request, default) is not null && calls == 3, "Invalid tags cannot consume a nonce");
        Assert(await connection.ReplyAsync(request, default) is null && calls == 3, "Replayed ciphertext cannot prompt again");
        using var fresh = Connect();
        var invalidated = new CborReader(ReadReply(await fresh.ReplyAsync(request, default), null));
        Assert(invalidated.ReadTextString() == "CryptoInvalidated", "A new port asks the SDK to re-handshake");

        using var next = new Initiator();
        next.Finish(ReadReply(await connection.ReplyAsync(Envelope(next.Start()), default), null));
        var old = client.Request("UnlockBiometrics", Guid.NewGuid().ToString("D"), new { user_id = user });
        Assert(await connection.ReplyAsync(old, default) is null && calls == 3, "Re-handshake discards prior traffic keys");
        try
        {
            await connection.ReplyAsync(next.Request("UnlockBiometrics", Guid.NewGuid().ToString("D"), new { user_id = user }),
                cancelled.Token);
            throw new InvalidOperationException("Cancelled approval returned a response");
        }
        catch (OperationCanceledException)
        {
            Assert(calls == 4 && issued!.All(value => value == 0), "Cancellation clears an issued key without replying");
        }
    }

    private static byte[] Envelope(byte[] frame, string? topic = null, string destination = Renderer) =>
        JsonSerializer.SerializeToUtf8Bytes(new
        {
            type = "bitwarden-ipc-message", message = new { destination, payload = frame.Select(value => (int)value), topic },
        });

    private static byte[] ReadReply(byte[]? response, string? topic)
    {
        using var json = JsonDocument.Parse(response ?? throw new InvalidOperationException("Missing SDK response"));
        var root = json.RootElement;
        Assert(root.GetProperty("type").GetString() == "forwarded-bitwarden-ipc-message"
            && root.GetProperty("originalSource").GetString() == Renderer && !root.TryGetProperty("user_key", out _),
            "The proxy preserves sender identity and exposes no key");
        var message = root.GetProperty("message");
        Assert(message.GetProperty("destination").GetProperty("BrowserBackground").GetProperty("id").GetString() == "Own"
            && (message.TryGetProperty("topic", out var route) ? route.GetString() : null) == topic, "Browser response routing");
        return message.GetProperty("payload").EnumerateArray().Select(value => value.GetByte()).ToArray();
    }

    private sealed class Initiator : IDisposable
    {
        private readonly ECDiffieHellman _key = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        private AesGcm? _outbound;
        private AesGcm? _inbound;
        private ulong _nonce;
        private byte[] _last = [];

        public byte[] Start()
        {
            var writer = new CborWriter();
            writer.WriteStartMap(1);
            writer.WriteTextString("HandshakeStart");
            writer.WriteStartMap(2);
            writer.WriteTextString("ciphersuite");
            writer.WriteTextString(Suite);
            writer.WriteTextString("noise_frame");
            writer.WriteStartArray(65);
            foreach (var value in PublicPoint()) writer.WriteInt32(value);
            writer.WriteEndArray();
            writer.WriteEndMap();
            writer.WriteEndMap();
            return writer.Encode();
        }

        public void Finish(byte[] frame)
        {
            var reader = new CborReader(frame);
            Assert(reader.ReadStartMap() == 1 && reader.ReadTextString() == "HandshakeFinish"
                && reader.ReadStartArray() == 81, "Expected SDK handshake response");
            var point = new byte[81];
            for (var index = 0; index < point.Length; index++) point[index] = checked((byte)reader.ReadInt32());
            reader.ReadEndArray();
            reader.ReadEndMap();
            Assert(point[0] == 4 && reader.BytesRemaining == 0, "Expected uncompressed P-256 point");
            using var peer = ECDiffieHellman.Create(new ECParameters
            {
                Curve = ECCurve.NamedCurves.nistP256,
                Q = new ECPoint { X = point[1..33], Y = point[33..65] },
            });
            using var peerPublic = peer.PublicKey;
            var name = System.Text.Encoding.ASCII.GetBytes(Suite.PadRight(32, '\0'));
            var hash = SHA256.HashData(SHA256.HashData([.. SHA256.HashData(name), .. PublicPoint()]));
            hash = SHA256.HashData([.. hash, .. point.AsSpan(0, 65)]);
            var shared = _key.DeriveRawSecretAgreement(peerPublic);
            var prk = HMACSHA256.HashData(name, shared);
            var chain = HMACSHA256.HashData(prk, new byte[] { 1 });
            using var handshake = new AesGcm(HMACSHA256.HashData(prk.AsSpan(), [.. chain, 2]), 16);
            handshake.Decrypt(new byte[12], [], point.AsSpan(65), [], hash);
            var keys = HMACSHA256.HashData(chain, Array.Empty<byte>());
            var first = HMACSHA256.HashData(keys, new byte[] { 1 });
            _outbound = new(first, 16);
            _inbound = new(HMACSHA256.HashData(keys.AsSpan(), [.. first, 2]), 16);
        }

        public byte[] Request(string kind, string id, object? argument)
        {
            var clear = JsonSerializer.SerializeToUtf8Bytes(new
            {
                request = argument, request_id = id, request_type = kind, response_topic = ResponseTopic + id,
            });
            var encrypted = new byte[clear.Length + 16];
            _outbound!.Encrypt(Nonce(++_nonce), clear, encrypted.AsSpan(0, clear.Length), encrypted.AsSpan(clear.Length));
            _last = encrypted;
            return RepeatLast(tamper: false);
        }

        public byte[] RepeatLast(bool tamper)
        {
            var writer = new CborWriter();
            writer.WriteStartMap(1);
            writer.WriteTextString("TransportFrame");
            writer.WriteStartMap(2);
            // Match the named fields without requiring their emission order.
            writer.WriteTextString("nonce");
            writer.WriteUInt64(_nonce);
            writer.WriteTextString("payload");
            var encrypted = _last.ToArray();
            if (tamper) encrypted[^1] ^= 0x80;
            writer.WriteByteString(encrypted);
            writer.WriteEndMap();
            writer.WriteEndMap();
            return Envelope(writer.Encode(), RequestTopic);
        }

        public byte[] Open(byte[] frame)
        {
            var reader = new CborReader(frame);
            Assert(reader.ReadStartMap() == 1 && reader.ReadTextString() == "TransportFrame"
                && reader.ReadStartMap() == 2 && reader.ReadTextString() == "payload", "Expected encrypted transport");
            var encrypted = reader.ReadByteString();
            Assert(reader.ReadTextString() == "nonce", "Response nonce field");
            var nonce = reader.ReadUInt64();
            var clear = new byte[encrypted.Length - 16];
            _inbound!.Decrypt(Nonce(nonce), encrypted.AsSpan(0, clear.Length), encrypted.AsSpan(clear.Length), clear);
            return clear;
        }

        private byte[] PublicPoint()
        {
            var point = _key.ExportParameters(false).Q;
            return [4, .. point.X!, .. point.Y!];
        }

        private static byte[] Nonce(ulong counter)
        {
            var nonce = new byte[12];
            BinaryPrimitives.WriteUInt64BigEndian(nonce.AsSpan(4), counter);
            return nonce;
        }

        public void Dispose()
        {
            _key.Dispose();
            _outbound?.Dispose();
            _inbound?.Dispose();
        }
    }

    private static void Assert(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }
}
