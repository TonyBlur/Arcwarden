using System.Text.Json;

namespace Bytewarden.Core;

internal sealed class BrowserUnlockConnection(
    BrowserUnlockProtocol legacy,
    BrowserSdkProtocol sdk) : IDisposable
{
    private enum Protocol { Legacy, Sdk }
    private Protocol? _protocol;

    public async Task<byte[]?> ReplyAsync(byte[] payload, CancellationToken cancellation)
    {
        using var document = JsonDocument.Parse(payload);
        var envelope = document.RootElement;
        var incoming = envelope.Text("type") switch
        {
            BrowserSdkProtocol.MessageType => Protocol.Sdk,
            null when envelope.Text("appId") is not null => Protocol.Legacy,
            _ => (Protocol?)null,
        };
        if (incoming is null || _protocol is not null && incoming != _protocol) return null;
        _protocol = incoming;
        return incoming == Protocol.Sdk
            ? await sdk.ReplyAsync(envelope, cancellation).ConfigureAwait(false)
            : await legacy.ReplyAsync(envelope, cancellation).ConfigureAwait(false);
    }

    public void Dispose()
    {
        legacy.Dispose();
        sdk.Dispose();
    }
}
