using System.Net.WebSockets;

namespace Arcwarden;

internal sealed class VaultNotificationSocket(WebSocket socket) : WebSocket
{
    private bool _sendingHandshake = true;

    public override WebSocketCloseStatus? CloseStatus => socket.CloseStatus;
    public override string? CloseStatusDescription => socket.CloseStatusDescription;
    public override WebSocketState State => socket.State;
    public override string? SubProtocol => socket.SubProtocol;

    public override void Abort() => socket.Abort();
    public override void Dispose() => socket.Dispose();

    public override Task CloseAsync(WebSocketCloseStatus status, string? description, CancellationToken cancellation) =>
        socket.CloseAsync(status, description, cancellation);

    public override Task CloseOutputAsync(WebSocketCloseStatus status, string? description, CancellationToken cancellation) =>
        socket.CloseOutputAsync(status, description, cancellation);

    public override Task<WebSocketReceiveResult> ReceiveAsync(ArraySegment<byte> buffer, CancellationToken cancellation) =>
        socket.ReceiveAsync(buffer, cancellation);

    public override ValueTask<ValueWebSocketReceiveResult> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellation = default) =>
        socket.ReceiveAsync(buffer, cancellation);

    public override Task SendAsync(ArraySegment<byte> buffer, WebSocketMessageType type, bool endOfMessage, CancellationToken cancellation) =>
        socket.SendAsync(buffer, SendType(type, endOfMessage), endOfMessage, cancellation);

    public override ValueTask SendAsync(ReadOnlyMemory<byte> buffer, WebSocketMessageType type, bool endOfMessage,
        CancellationToken cancellation = default) =>
        socket.SendAsync(buffer, SendType(type, endOfMessage), endOfMessage, cancellation);

    public override ValueTask SendAsync(ReadOnlyMemory<byte> buffer, WebSocketMessageType type, WebSocketMessageFlags flags,
        CancellationToken cancellation = default) =>
        socket.SendAsync(buffer, SendType(type, (flags & WebSocketMessageFlags.EndOfMessage) != 0), flags, cancellation);

    private WebSocketMessageType SendType(WebSocketMessageType type, bool endOfMessage)
    {
        // The SignalR handshake is JSON. Vaultwarden specifically dispatches
        // it as WebSocket text, even when all later hub messages are binary.
        if (!_sendingHandshake) return type;
        _sendingHandshake = !endOfMessage;
        return WebSocketMessageType.Text;
    }
}
