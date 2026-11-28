using System.Net;
using System.Net.Sockets;
using System.Text;

namespace Arcwarden.Core;

internal sealed class EnterpriseSsoLoopback : IDisposable
{
    private const int MaxHeaderBytes = 16 * 1024;
    private readonly TcpListener[] _listeners;
    public int Port { get; }

    private EnterpriseSsoLoopback(int port, TcpListener[] listeners) => (Port, _listeners) = (port, listeners);

    internal static EnterpriseSsoLoopback Open()
    {
        for (var port = 8065; port <= 8070; port++)
        {
            var listeners = new List<TcpListener>(2);
            try
            {
                Bind(IPAddress.Loopback);
                if (Socket.OSSupportsIPv6)
                {
                    try { Bind(IPAddress.IPv6Loopback); }
                    catch (SocketException error) when (error.SocketErrorCode is SocketError.AddressFamilyNotSupported
                        or SocketError.AddressNotAvailable) { }
                }
                return new(port, listeners.ToArray());
            }
            catch (SocketException)
            {
                foreach (var listener in listeners) listener.Stop();
            }

            void Bind(IPAddress address)
            {
                var listener = new TcpListener(address, port) { ExclusiveAddressUse = true };
                try { listener.Start(4); }
                catch { listener.Stop(); throw; }
                listeners.Add(listener);
            }
        }
        throw new SocketException((int)SocketError.AddressAlreadyInUse);
    }

    internal async Task<EnterpriseSsoCode?> WaitAsync(EnterpriseSsoRequest request, string browserMessage, CancellationToken cancellation)
    {
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        var accepts = _listeners.Select(listener => AcceptAsync(listener, request, browserMessage, stop.Token)).ToArray();
        try { return await (await Task.WhenAny(accepts).ConfigureAwait(false)).ConfigureAwait(false); }
        finally
        {
            stop.Cancel();
            try { await Task.WhenAll(accepts).ConfigureAwait(false); }
            catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        }
    }

    private async Task<EnterpriseSsoCode?> AcceptAsync(TcpListener listener, EnterpriseSsoRequest request, string message,
        CancellationToken cancellation)
    {
        while (true)
        {
            using var client = await listener.AcceptTcpClientAsync(cancellation).ConfigureAwait(false);
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            deadline.CancelAfter(TimeSpan.FromSeconds(3));
            var stream = client.GetStream();
            EnterpriseSsoRequest.Callback? callback = null;
            try
            {
                var target = await ReadTargetAsync(stream, deadline.Token).ConfigureAwait(false);
                if (target is not null) callback = request.ReadCallback(target);
                var body = callback is null ? "Invalid sign-in callback." : message;
                var html = Encoding.UTF8.GetBytes($"<!doctype html><meta charset=utf-8><title>Arcwarden</title><p>{WebUtility.HtmlEncode(body)}</p>");
                var status = callback is null ? "400 Bad Request" : "200 OK";
                var headers = Encoding.ASCII.GetBytes($"HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\n"
                    + $"Content-Length: {html.Length}\r\nConnection: close\r\nCache-Control: no-store\r\n"
                    + "Referrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'none'; frame-ancestors 'none'\r\n\r\n");
                await stream.WriteAsync(headers, deadline.Token).ConfigureAwait(false);
                await stream.WriteAsync(html, deadline.Token).ConfigureAwait(false);
            }
            catch (Exception error) when (error is IOException or SocketException or OperationCanceledException)
            {
                cancellation.ThrowIfCancellationRequested();
            }
            if (callback is not null) return callback.Code;
        }
    }

    private async Task<string?> ReadTargetAsync(NetworkStream stream, CancellationToken cancellation)
    {
        var bytes = new byte[MaxHeaderBytes];
        var length = 0;
        while (length < bytes.Length)
        {
            var next = await stream.ReadAsync(bytes.AsMemory(length), cancellation).ConfigureAwait(false);
            if (next == 0) return null;
            var separator = bytes.AsSpan(Math.Max(0, length - 3), Math.Min(length, 3) + next).IndexOf("\r\n\r\n"u8);
            var start = Math.Max(0, length - 3);
            length += next;
            if (separator >= 0)
            {
                var lines = Encoding.ASCII.GetString(bytes, 0, start + separator).Split("\r\n");
                var first = lines[0].Split(' ');
                var hosts = lines.Skip(1).Where(line => line.StartsWith("Host:", StringComparison.OrdinalIgnoreCase)).ToArray();
                return first is ["GET", var target, "HTTP/1.1"] && hosts is [var host]
                    && host[5..].Trim().Equals($"localhost:{Port}", StringComparison.OrdinalIgnoreCase) ? target : null;
            }
        }
        return null;
    }

    public void Dispose()
    {
        foreach (var listener in _listeners) listener.Stop();
    }
}
