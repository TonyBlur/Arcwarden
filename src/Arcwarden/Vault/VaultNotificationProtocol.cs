using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Text.Json;
using Arcwarden.Core;
using MessagePack;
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
            catch (Exception error) when (error is InvalidDataException or MessagePackSerializationException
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
        var reader = new MessagePackReader(frame);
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

    private static InvocationMessage? ReadInvocation(ref MessagePackReader reader, int count, IInvocationBinder binder)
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

    private static void SkipValue(ref MessagePackReader reader, int depth = 0)
    {
        if (depth >= 16) throw new InvalidDataException("Notification data is nested too deeply.");
        var entries = reader.NextMessagePackType switch
        {
            MessagePackType.Array => (long)reader.ReadArrayHeader(),
            MessagePackType.Map => 2L * reader.ReadMapHeader(),
            _ => -1,
        };
        if (entries < 0)
        {
            reader.Skip();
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
                >= 0 and <= 10 or 17 or 18 or 19 or 25 or 27 => new(VaultServerUpdate.Vault),
                >= 12 and <= 14 => new(VaultServerUpdate.Sends),
                15 when Payload.UserId == user && Payload.ItemId is not null => new(VaultServerUpdate.DeviceLogin),
                11 when Payload.UserId == user && Payload.LogoutReason is null => new(VaultServerUpdate.SignOut),
                11 => new(VaultServerUpdate.Vault),
                _ => default,
            };
        }
    }

    private static PushMessage ReadNotification(ref MessagePackReader reader)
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

    private static PushPayload ReadPayload(ref MessagePackReader reader)
    {
        if (reader.TryReadNil()) return default;
        if (reader.NextMessagePackType == MessagePackType.String)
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
                case "id" when reader.NextMessagePackType == MessagePackType.String:
                    item = ReadItemId(reader.ReadString());
                    break;
                case "organizationid":
                    organizationScoped = !reader.TryReadNil();
                    if (organizationScoped)
                    {
                        if (reader.NextMessagePackType == MessagePackType.String) organization = ReadItemId(reader.ReadString());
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

    private static int ReadFieldCount(ref MessagePackReader reader)
    {
        var fields = reader.ReadMapHeader();
        return fields <= 64 ? fields : throw new MessagePackSerializationException("Too many notification fields.");
    }

    private static Guid? ReadItemId(string? value) =>
        Guid.TryParse(value, out var id) && id != Guid.Empty ? id : null;

    private static Guid? ReadUser(string? id) => id is null ? null :
        Guid.TryParse(id, out var user) && user != Guid.Empty ? user : throw new MessagePackSerializationException("Invalid notification account.");
}
