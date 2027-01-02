using System.Buffers;
using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Text;
using System.Text.Json;
using Arcwarden.Core;
using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.SignalR;
using Microsoft.AspNetCore.SignalR.Protocol;

namespace Arcwarden;

// Both notification hubs use SignalR MessagePack v1. They only send one-way
// invocations, so no general-purpose serializer or runtime types are needed.
internal sealed class VaultNotificationProtocol : IHubProtocol
{
    internal const string AccountUpdate = "ReceiveMessage";
    internal const string DeviceApproval = "AuthRequestResponseRecieved";
    internal const int MaxFrameSize = 64 * 1024;
    private static readonly byte[] Ping = [2, 0x91, 6];
    private static readonly byte[] Close = [3, 0x92, 7, 0xc0];

    public string Name => "messagepack";
    public int Version => 1;
    public TransferFormat TransferFormat => TransferFormat.Binary;
    public bool IsVersionSupported(int version) => version == Version;

    public bool TryParseMessage(ref ReadOnlySequence<byte> input, IInvocationBinder binder, [NotNullWhen(true)] out HubMessage? message)
    {
        while (TryReadFrame(ref input, out var frame))
        {
            try
            {
                if (ReadMessage(frame, binder) is { } result)
                {
                    message = result;
                    return true;
                }
            }
            catch (Exception error) when (error is InvalidDataException
                or EndOfStreamException or OverflowException or JsonException)
            {
                // A complete frame with a malformed payload cannot invalidate later frames.
            }
        }
        message = null;
        return false;
    }

    public void WriteMessage(HubMessage message, IBufferWriter<byte> output) =>
        output.Write(GetMessageBytes(message).Span);

    public ReadOnlyMemory<byte> GetMessageBytes(HubMessage message) => message switch
    {
        PingMessage => Ping,
        CloseMessage { Error: null, AllowReconnect: false } => Close,
        _ => throw new NotSupportedException("The notification client only sends ping and normal close messages."),
    };

    private static bool TryReadFrame(ref ReadOnlySequence<byte> input, out ReadOnlySequence<byte> frame)
    {
        frame = default;
        var bytes = new SequenceReader<byte>(input);
        var length = 0;
        for (var offset = 0; offset <= 14 && bytes.TryRead(out var next); offset += 7)
        {
            length |= (next & 0x7f) << offset;
            if (length > MaxFrameSize || (offset == 14 && next >= 0x80))
                throw new InvalidDataException("Notification frame exceeds the supported size.");
            if (next >= 0x80) continue;
            if (length == 0) throw new InvalidDataException("Empty notification frame.");
            if (bytes.Remaining < length) return false;
            frame = input.Slice(bytes.Position, length);
            input = input.Slice(frame.End);
            return true;
        }
        return false;
    }

    private static HubMessage? ReadMessage(ReadOnlySequence<byte> frame, IInvocationBinder binder)
    {
        var span = frame.IsSingleSegment ? frame.FirstSpan : frame.ToArray();
        var reader = new FrameReader(span);
        var count = reader.ReadArrayHeader();
        var type = reader.ReadInt32();
        HubMessage? message = type switch
        {
            1 when count is 5 or 6 => ReadInvocation(ref reader, count, binder),
            6 when count == 1 => PingMessage.Instance,
            7 when count is 2 or 3 => new CloseMessage(reader.ReadString(), count == 3 && reader.ReadBoolean()),
            _ => null,
        };
        return reader.End ? message : null;
    }

    private static InvocationMessage? ReadInvocation(ref FrameReader reader, int count, IInvocationBinder binder)
    {
        var headers = reader.ReadMapHeader();
        if (headers > 64) return null;
        for (var i = 0; i < headers; i++)
        {
            _ = reader.ReadString();
            _ = reader.ReadString();
        }

        var invocationId = reader.ReadString();
        var name = reader.ReadString();
        if (!string.IsNullOrEmpty(invocationId) || name is not (AccountUpdate or DeviceApproval)
            || binder.GetParameterTypes(name) is not [var parameter] || parameter != typeof(PushMessage)
            || reader.ReadArrayHeader() != 1)
            return null;

        var notice = ReadNotification(ref reader);
        // ASP.NET includes an empty stream-ID array. Vaultwarden omits it.
        if (count == 6 && reader.ReadArrayHeader() != 0) return null;
        return new InvocationMessage(name, [notice]);
    }

    private static void SkipValue(ref FrameReader reader, int depth = 0)
    {
        if (depth >= 16) throw new InvalidDataException("Notification data is nested too deeply.");
        var entries = reader.NextKind switch
        {
            ValueKind.Array => (long)reader.ReadArrayHeader(),
            ValueKind.Map => 2L * reader.ReadMapHeader(),
            _ => -1,
        };
        if (entries < 0)
        {
            reader.SkipScalar();
            return;
        }
        if (entries > MaxFrameSize) throw new InvalidDataException("Too many nested notification items.");
        for (var i = 0; i < entries; i++) SkipValue(ref reader, depth + 1);
    }

    internal readonly record struct PushPayload(Guid? UserId, int? LogoutReason, Guid? ItemId, bool OrganizationScoped,
        Guid? OrganizationId = null, bool CollectionChange = false);

    internal readonly record struct PushMessage(int Type, string? ContextId, PushPayload Payload)
    {
        internal VaultNotification GetUpdate(Guid user, Guid device)
        {
            if (Guid.TryParse(ContextId, out var origin) && origin == device || Payload.UserId is { } target && target != user)
                return default;

            // Bitwarden's NotificationType enum. An item ID only selects the authenticated read.
            return Type switch
            {
                0 or 1 when !Payload.CollectionChange && Payload.OrganizationId is { } organization
                    && Payload.ItemId is { } shared
                    => new(VaultServerUpdate.Vault, shared, CipherOrganization: organization),
                0 or 1 when !Payload.CollectionChange && Payload.UserId == user && !Payload.OrganizationScoped && Payload.ItemId is { } id
                    => new(VaultServerUpdate.Vault, id),
                7 or 8 when Payload.UserId == user && !Payload.OrganizationScoped && Payload.ItemId is { } folder
                    => new(VaultServerUpdate.Vault, FolderId: folder),
                >= 0 and <= 10 or 17 or 18 or 19 or 25 or 27 or 30 => new(VaultServerUpdate.Vault),
                >= 12 and <= 14 => new(VaultServerUpdate.Sends),
                15 when Payload.UserId == user && Payload.ItemId is not null => new(VaultServerUpdate.DeviceLogin),
                11 when Payload.UserId == user && Payload.LogoutReason is null => new(VaultServerUpdate.SignOut),
                11 => new(VaultServerUpdate.Vault),
                _ => default,
            };
        }
    }

    private static PushMessage ReadNotification(ref FrameReader reader)
    {
        var fields = ReadFieldCount(ref reader);
        var type = -1;
        string? context = null;
        PushPayload payload = default;
        for (var index = 0; index < fields; index++)
        {
            switch (reader.ReadString()?.ToLowerInvariant())
            {
                case "type": type = reader.ReadInt32(); break;
                case "contextid": context = reader.ReadString(); break;
                case "payload": payload = ReadPayload(ref reader); break;
                default: SkipValue(ref reader); break;
            }
        }
        return new(type, context, payload);
    }

    private static PushPayload ReadPayload(ref FrameReader reader)
    {
        if (reader.TryReadNil()) return default;
        if (reader.NextKind == ValueKind.String)
        {
            using var json = JsonDocument.Parse(reader.ReadString() ?? "{}");
            var value = json.RootElement;
            return new(ReadUser(value.Text("userId")), ReadReason(value.Field("reason")), ReadItemId(value.Text("id")),
                value.Field("organizationId").ValueKind is not (JsonValueKind.Undefined or JsonValueKind.Null),
                ReadItemId(value.Text("organizationId")),
                value.Field("collectionIds").ValueKind is not (JsonValueKind.Undefined or JsonValueKind.Null));
        }

        Guid? user = null;
        int? reason = null;
        Guid? item = null;
        var organizationScoped = false;
        Guid? organization = null;
        var collectionChange = false;
        var fields = ReadFieldCount(ref reader);
        for (var index = 0; index < fields; index++)
        {
            switch (reader.ReadString()?.ToLowerInvariant())
            {
                case "userid": user = ReadUser(reader.ReadString()); break;
                case "reason": reason = reader.TryReadNil() ? null : reader.ReadInt32(); break;
                case "id" when reader.NextKind == ValueKind.String:
                    item = ReadItemId(reader.ReadString());
                    break;
                case "organizationid":
                    organizationScoped = !reader.TryReadNil();
                    if (organizationScoped)
                    {
                        if (reader.NextKind == ValueKind.String) organization = ReadItemId(reader.ReadString());
                        else SkipValue(ref reader);
                    }
                    break;
                case "collectionids":
                    collectionChange = !reader.TryReadNil();
                    if (collectionChange) SkipValue(ref reader);
                    break;
                default: SkipValue(ref reader); break;
            }
        }
        return new(user, reason, item, organizationScoped, organization, collectionChange);
    }

    private static int? ReadReason(JsonElement value) => value.ValueKind switch
    {
        JsonValueKind.Undefined or JsonValueKind.Null => null,
        JsonValueKind.Number when value.TryGetInt32(out var reason) => reason,
        JsonValueKind.String when int.TryParse(value.GetString(), out var reason) => reason,
        _ => -1,
    };

    private static int ReadFieldCount(ref FrameReader reader)
    {
        var fields = reader.ReadMapHeader();
        return fields <= 64 ? fields : throw new InvalidDataException("Too many notification fields.");
    }

    private static Guid? ReadItemId(string? value) =>
        Guid.TryParse(value, out var id) && id != Guid.Empty ? id : null;

    private static Guid? ReadUser(string? id) => id is null ? null :
        Guid.TryParse(id, out var user) && user != Guid.Empty ? user : throw new InvalidDataException("Invalid notification account.");

    private enum ValueKind { Scalar, String, Array, Map }

    private ref struct FrameReader(ReadOnlySpan<byte> buffer)
    {
        private readonly ReadOnlySpan<byte> _buffer = buffer;
        private int _offset;

        internal readonly bool End => _offset == _buffer.Length;

        internal readonly ValueKind NextKind => Peek() switch
        {
            >= 0xa0 and <= 0xbf or 0xd9 or 0xda or 0xdb => ValueKind.String,
            >= 0x90 and <= 0x9f or 0xdc or 0xdd => ValueKind.Array,
            >= 0x80 and <= 0x8f or 0xde or 0xdf => ValueKind.Map,
            _ => ValueKind.Scalar,
        };

        internal bool TryReadNil()
        {
            if (Peek() != 0xc0) return false;
            _offset++;
            return true;
        }

        internal bool ReadBoolean() => ReadByte() switch
        {
            0xc2 => false,
            0xc3 => true,
            _ => throw new InvalidDataException("Expected MessagePack boolean."),
        };

        internal int ReadInt32()
        {
            var code = ReadByte();
            return code switch
            {
                <= 0x7f => code,
                >= 0xe0 => (sbyte)code,
                0xcc => ReadByte(),
                0xcd => ReadUInt16(),
                0xce => checked((int)ReadUInt32()),
                0xcf => checked((int)ReadUInt64()),
                0xd0 => (sbyte)ReadByte(),
                0xd1 => BinaryPrimitives.ReadInt16BigEndian(ReadBytes(2)),
                0xd2 => BinaryPrimitives.ReadInt32BigEndian(ReadBytes(4)),
                0xd3 => checked((int)BinaryPrimitives.ReadInt64BigEndian(ReadBytes(8))),
                _ => throw new InvalidDataException("Expected MessagePack integer."),
            };
        }

        internal string? ReadString()
        {
            var code = ReadByte();
            if (code == 0xc0) return null;
            var length = code switch
            {
                >= 0xa0 and <= 0xbf => code & 0x1f,
                0xd9 => ReadByte(),
                0xda => ReadUInt16(),
                0xdb => ReadLength32(),
                _ => throw new InvalidDataException("Expected MessagePack string."),
            };
            return Encoding.UTF8.GetString(ReadBytes(length));
        }

        internal int ReadArrayHeader() => ReadByte() switch
        {
            >= 0x90 and <= 0x9f and var code => code & 0x0f,
            0xdc => ReadUInt16(),
            0xdd => ReadLength32(),
            _ => throw new InvalidDataException("Expected MessagePack array."),
        };

        internal int ReadMapHeader() => ReadByte() switch
        {
            >= 0x80 and <= 0x8f and var code => code & 0x0f,
            0xde => ReadUInt16(),
            0xdf => ReadLength32(),
            _ => throw new InvalidDataException("Expected MessagePack map."),
        };

        internal void SkipScalar()
        {
            var code = ReadByte();
            var skip = code switch
            {
                <= 0x7f or >= 0xe0 or 0xc0 or 0xc2 or 0xc3 => 0,
                >= 0xa0 and <= 0xbf => code & 0x1f,
                0xcc or 0xd0 => 1,
                0xcd or 0xd1 or 0xd4 => 2,
                0xd5 => 3,
                0xca or 0xce or 0xd2 => 4,
                0xd6 => 5,
                0xcb or 0xcf or 0xd3 => 8,
                0xd7 => 9,
                0xd8 => 17,
                0xc4 or 0xd9 => ReadByte(),
                0xc5 or 0xda => ReadUInt16(),
                0xc6 or 0xdb => ReadLength32(),
                0xc7 => checked(ReadByte() + 1),
                0xc8 => checked(ReadUInt16() + 1),
                0xc9 => checked(ReadLength32() + 1),
                _ => throw new InvalidDataException("Unsupported MessagePack token."),
            };
            _ = ReadBytes(skip);
        }

        private readonly byte Peek() => _offset < _buffer.Length
            ? _buffer[_offset] : throw new EndOfStreamException("Unexpected end of MessagePack frame.");

        private byte ReadByte() => _offset < _buffer.Length
            ? _buffer[_offset++] : throw new EndOfStreamException("Unexpected end of MessagePack frame.");

        private ushort ReadUInt16() => BinaryPrimitives.ReadUInt16BigEndian(ReadBytes(2));
        private uint ReadUInt32() => BinaryPrimitives.ReadUInt32BigEndian(ReadBytes(4));
        private ulong ReadUInt64() => BinaryPrimitives.ReadUInt64BigEndian(ReadBytes(8));

        private int ReadLength32()
        {
            var length = ReadUInt32();
            return length <= MaxFrameSize ? (int)length : throw new InvalidDataException("MessagePack payload exceeds frame size.");
        }

        private ReadOnlySpan<byte> ReadBytes(int count)
        {
            if ((uint)count > (uint)(_buffer.Length - _offset))
                throw new EndOfStreamException("Unexpected end of MessagePack frame.");
            var slice = _buffer.Slice(_offset, count);
            _offset += count;
            return slice;
        }
    }
}
