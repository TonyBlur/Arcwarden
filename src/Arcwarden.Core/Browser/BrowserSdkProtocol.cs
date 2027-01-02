using System.Formats.Cbor;
using System.Security.Cryptography;
using System.Text.Json;

namespace Arcwarden.Core;

internal sealed class BrowserSdkProtocol(
    Func<Guid, CancellationToken, Task<int>> status,
    Func<CancellationToken, Task<bool>> authenticate,
    Func<Guid, CancellationToken, Task<byte[]?>> unlock,
    string version,
    BrowserSharedUnlockHub? sharedUnlock = null,
    Func<Func<byte[]?>, CancellationToken, Task>? pushFrame = null) : IDisposable
{
    private const int MaxPayload = 8 * 1024;
    internal const string MessageType = "bitwarden-ipc-message";
    private const string Desktop = "DesktopRenderer";
    private const string RequestTopic = "RpcRequestMessage";
    private const string ResponsePrefix = "RpcResponseMessage:";
    private readonly BrowserNoiseChannel _noise = new();
    private readonly Guid _peerId = Guid.NewGuid();
    private bool _peerRegistered;

    private enum FrameKind { Start, Transport, Invalidate }
    private sealed record Frame(FrameKind Kind, byte[]? Payload = null, ulong Counter = 0);

    public async Task<byte[]?> ReplyAsync(JsonElement envelope, CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        var message = envelope.Field("message");
        if (message.Text("destination") != Desktop || Decode(message.Field("payload")) is not { } frame) return null;
        var topic = message.Text("topic");
        switch (frame.Kind)
        {
            case FrameKind.Invalidate:
                UnregisterSharedUnlockPeer();
                _noise.Dispose();
                return null;
            case FrameKind.Start:
                if (topic is not null) return null;
                try
                {
                    UnregisterSharedUnlockPeer();
                    var handshake = _noise.AcceptHandshake(frame.Payload!);
                    var finish = Reply(null, "HandshakeFinish", writer => WriteByteArray(writer, handshake));
                    if (pushFrame is not null)
                    {
                        await pushFrame(() => finish, cancellation).ConfigureAwait(false);
                        RegisterSharedUnlockPeer();
                        return null;
                    }
                    RegisterSharedUnlockPeer();
                    return finish;
                }
                catch (CryptographicException) { return null; }
            case FrameKind.Transport:
                if (!_noise.IsEstablished)
                {
                    var writer = new CborWriter();
                    writer.WriteTextString("CryptoInvalidated");
                    return Envelope(null, writer.Encode());
                }
                break;
        }

        var clear = _noise.Decrypt(frame.Counter, frame.Payload!);
        if (clear is null) return null;
        try
        {
            // The transport topic is unauthenticated routing metadata. RPC
            // identifiers, types, arguments, and response topics are encrypted.
            if (topic == RequestTopic)
                return await HandleRequestAsync(clear, cancellation).ConfigureAwait(false);
            if (topic == BrowserSharedUnlockHub.Topic && sharedUnlock is not null)
            {
                RegisterSharedUnlockPeer();
                await sharedUnlock.HandleIncomingAsync(_peerId, clear, cancellation).ConfigureAwait(false);
            }
            return null;
        }
        finally { CryptographicOperations.ZeroMemory(clear); }
    }

    private async Task<byte[]?> HandleRequestAsync(byte[] clear, CancellationToken cancellation)
    {
        JsonDocument parsed;
        try { parsed = JsonDocument.Parse(clear); }
        catch (JsonException) { return null; }
        using var document = parsed;
        var rpc = document.RootElement;
        var requestType = rpc.Text("request_type");
        var requestId = rpc.Text("request_id");
        if (requestType is not { Length: > 0 and <= 96 } ||
            !Guid.TryParseExact(requestId, "D", out var id) || id == Guid.Empty) return null;
        var responseTopic = ResponsePrefix + requestId;
        if (rpc.Text("response_topic") != responseTopic) return null;

        var request = rpc.Field("request");
        var hasUser = Guid.TryParseExact(request.Text("user_id"), "D", out var user) && user != Guid.Empty;
        var available = false;
        var availability = BrowserUnlockProtocol.UnmatchedAccount;
        byte[]? key = null;
        try
        {
            switch (requestType)
            {
                case "AuthenticateBiometrics" when request.ValueKind == JsonValueKind.Null:
                    available = await authenticate(cancellation).ConfigureAwait(false);
                    break;
                case "GetBiometricsStatus" when hasUser:
                    availability = await status(user, cancellation).ConfigureAwait(false);
                    break;
                case "UnlockBiometrics" when hasUser:
                    if (await status(user, cancellation).ConfigureAwait(false) == BrowserUnlockProtocol.Available)
                        key = await unlock(user, cancellation).ConfigureAwait(false);
                    break;
            }
            cancellation.ThrowIfCancellationRequested();
            var response = BrowserUnlockProtocol.Write(writer =>
            {
                writer.WriteString("request_id", requestId);
                writer.WriteString("request_type", requestType);
                writer.WriteStartObject("result");
                switch (requestType)
                {
                    case "DiscoverRequest" when request.ValueKind == JsonValueKind.Null:
                        writer.WriteStartObject("Ok");
                        writer.WriteString("version", version);
                        writer.WriteEndObject();
                        break;
                    case "GetBiometricsStatus" when hasUser:
                        writer.WriteString("Ok", availability switch
                        {
                            BrowserUnlockProtocol.Available => "Available",
                            BrowserUnlockProtocol.UnlockNeeded => "UnlockNeeded",
                            BrowserUnlockProtocol.HardwareUnavailable => "HardwareUnavailable",
                            _ => "NotEnabled",
                        });
                        break;
                    case "AuthenticateBiometrics" when request.ValueKind == JsonValueKind.Null:
                        writer.WriteBoolean("Ok", available);
                        break;
                    case "UnlockBiometrics" when hasUser:
                        writer.WriteStartObject("Ok");
                        if (BrowserUnlockProtocol.IsSupportedUserKey(key)) writer.WriteBase64String("user_key", key);
                        else writer.WriteNull("user_key");
                        writer.WriteEndObject();
                        break;
                    case "DiscoverRequest" or "GetBiometricsStatus" or "AuthenticateBiometrics" or "UnlockBiometrics":
                        writer.WriteStartObject("Err");
                        writer.WriteString("RequestDeserialization", "Invalid request arguments");
                        writer.WriteEndObject();
                        break;
                    default:
                        writer.WriteString("Err", "NoHandlerFound");
                        break;
                }
                writer.WriteEndObject();
            });
            try
            {
                if (pushFrame is not null)
                {
                    await pushFrame(() => EncryptTopicMessage(responseTopic, response), cancellation).ConfigureAwait(false);
                    return null;
                }
                return EncryptTopicMessage(responseTopic, response);
            }
            finally { CryptographicOperations.ZeroMemory(response); }
        }
        finally { if (key is not null) CryptographicOperations.ZeroMemory(key); }
    }

    private static Frame? Decode(JsonElement payload)
    {
        if (payload.ValueKind != JsonValueKind.Array || payload.GetArrayLength() is 0 or > MaxPayload) return null;
        var bytes = new byte[payload.GetArrayLength()];
        var index = 0;
        foreach (var element in payload.EnumerateArray())
        {
            if (element.ValueKind != JsonValueKind.Number || !element.TryGetByte(out bytes[index++])) return null;
        }
        try
        {
            var reader = new CborReader(bytes, CborConformanceMode.Strict);
            if (reader.PeekState() == CborReaderState.TextString)
                return reader.ReadTextString() == "CryptoInvalidated" && reader.BytesRemaining == 0
                    ? new(FrameKind.Invalidate) : null;
            if (reader.ReadStartMap() != 1) return null;
            var kind = reader.ReadTextString() switch
            {
                "HandshakeStart" => FrameKind.Start,
                "TransportFrame" => FrameKind.Transport,
                _ => FrameKind.Invalidate,
            };
            if (kind == FrameKind.Invalidate || reader.ReadStartMap() != 2) return null;
            byte[]? frame = null;
            string? suite = null;
            ulong counter = 0;
            for (var property = 0; property < 2; property++)
            {
                switch (reader.ReadTextString())
                {
                    case "ciphersuite" when kind == FrameKind.Start: suite = reader.ReadTextString(); break;
                    case "noise_frame" when kind == FrameKind.Start: frame = ReadPublicKey(reader); break;
                    case "payload" when kind == FrameKind.Transport: frame = reader.ReadByteString(); break;
                    case "nonce" when kind == FrameKind.Transport: counter = reader.ReadUInt64(); break;
                    default: return null;
                }
            }
            reader.ReadEndMap();
            reader.ReadEndMap();
            if (reader.BytesRemaining != 0 || frame is null) return null;
            if (kind == FrameKind.Start && suite != BrowserNoiseChannel.CipherSuite) return null;
            if (kind == FrameKind.Transport && (counter is 0 or ulong.MaxValue || frame.Length < BrowserNoiseChannel.TagSize)) return null;
            return new(kind, frame, counter);
        }
        catch (Exception error) when (error is CborContentException or InvalidOperationException or OverflowException)
        { return null; }
    }

    private static byte[] ReadPublicKey(CborReader reader)
    {
        if (reader.ReadStartArray() != BrowserNoiseChannel.PublicKeySize) throw new InvalidOperationException();
        var key = new byte[BrowserNoiseChannel.PublicKeySize];
        for (var index = 0; index < key.Length; index++) key[index] = checked((byte)reader.ReadUInt32());
        reader.ReadEndArray();
        return key;
    }

    private static void WriteByteArray(CborWriter writer, byte[] bytes)
    {
        writer.WriteStartArray(bytes.Length);
        foreach (var value in bytes) writer.WriteUInt32(value);
        writer.WriteEndArray();
    }

    private static byte[] Reply(string? topic, string kind, Action<CborWriter> body)
    {
        var writer = new CborWriter();
        writer.WriteStartMap(1);
        writer.WriteTextString(kind);
        body(writer);
        writer.WriteEndMap();
        return Envelope(topic, writer.Encode());
    }

    private static byte[] Envelope(string? topic, byte[] frame) => BrowserUnlockProtocol.Write(writer =>
    {
        writer.WriteString("type", "forwarded-bitwarden-ipc-message");
        writer.WriteString("originalSource", Desktop);
        writer.WriteStartObject("message");
        writer.WriteStartObject("destination");
        writer.WriteStartObject("BrowserBackground");
        writer.WriteString("id", "Own");
        writer.WriteEndObject();
        writer.WriteEndObject();
        if (topic is not null) writer.WriteString("topic", topic);
        writer.WriteStartArray("payload");
        foreach (var value in frame) writer.WriteNumberValue(value);
        writer.WriteEndArray();
        writer.WriteEndObject();
    });

    public byte[]? EncryptTopicMessage(string topic, ReadOnlySpan<byte> clear)
    {
        if (_noise.TryEncrypt(clear) is not { } encrypted) return null;
        var (counter, ciphertext) = encrypted;
        return Reply(topic, "TransportFrame", writer =>
        {
            writer.WriteStartMap(2);
            writer.WriteTextString("payload");
            writer.WriteByteString(ciphertext);
            writer.WriteTextString("nonce");
            writer.WriteUInt64(counter);
            writer.WriteEndMap();
        });
    }

    private void RegisterSharedUnlockPeer()
    {
        if (_peerRegistered || sharedUnlock is null || pushFrame is null) return;
        _peerRegistered = true;
        sharedUnlock.RegisterPeer(_peerId, async (clearPayload, token) =>
        {
            var copy = clearPayload.ToArray();
            try
            {
                await pushFrame(() => EncryptTopicMessage(BrowserSharedUnlockHub.Topic, copy), token).ConfigureAwait(false);
            }
            finally { CryptographicOperations.ZeroMemory(copy); }
        });
    }

    private void UnregisterSharedUnlockPeer()
    {
        if (!_peerRegistered) return;
        _peerRegistered = false;
        sharedUnlock?.UnregisterPeer(_peerId);
    }

    public void Dispose()
    {
        UnregisterSharedUnlockPeer();
        _noise.Dispose();
    }
}
