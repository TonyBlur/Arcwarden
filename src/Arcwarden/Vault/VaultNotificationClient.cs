using System.Diagnostics;
using System.Net;
using System.Net.WebSockets;
using Arcwarden.Core;
using Microsoft.AspNetCore.Http.Connections;
using Microsoft.AspNetCore.SignalR.Client;
using Microsoft.AspNetCore.SignalR.Protocol;
using Microsoft.Extensions.DependencyInjection;
using static Arcwarden.VaultNotificationProtocol;

namespace Arcwarden;

[Flags]
internal enum VaultServerUpdate
{
    None = 0,
    Vault = 1,
    Sends = 2,
    SignOut = 4,
    DeviceLogin = 8,
}

internal readonly record struct VaultNotification(VaultServerUpdate Update, Guid? CipherId = null, Guid? FolderId = null,
    Guid? CipherOrganization = null);

internal sealed class VaultNotificationBatch
{
    private readonly object _gate = new();
    private readonly Dictionary<Guid, Guid?> _cipherIds = [];
    private readonly HashSet<Guid> _folderIds = [];
    private VaultServerUpdate _updates;
    private bool _fullVault;

    // The first update schedules a dispatcher timer. Later updates join its batch.
    internal bool Add(VaultNotification notification)
    {
        lock (_gate)
        {
            var first = _updates == VaultServerUpdate.None;
            _updates |= notification.Update;
            if ((notification.Update & VaultServerUpdate.Vault) != 0 && !_fullVault)
            {
                if (notification.CipherId is { } cipher)
                {
                    if (_cipherIds.TryGetValue(cipher, out var organization) && organization != notification.CipherOrganization)
                        _fullVault = true;
                    else _cipherIds[cipher] = notification.CipherOrganization;
                }
                if (notification.FolderId is { } folder) _folderIds.Add(folder);
                if (_fullVault || notification is { CipherId: null, FolderId: null } ||
                    _cipherIds.Count + _folderIds.Count > VaultSession.IncrementalChangeBatchLimit)
                {
                    _fullVault = true;
                    _cipherIds.Clear();
                    _folderIds.Clear();
                }
            }
            return first;
        }
    }

    internal (VaultServerUpdate Updates, VaultIncrementalChanges? Changes, bool SyncDeferred) Take(bool deferSync = false)
    {
        lock (_gate)
        {
            if (deferSync)
            {
                var deviceLogin = _updates & VaultServerUpdate.DeviceLogin;
                _updates &= ~VaultServerUpdate.DeviceLogin;
                return (deviceLogin, null, _updates != VaultServerUpdate.None);
            }

            var changes = _fullVault || _cipherIds.Count + _folderIds.Count == 0 ? null
                : new VaultIncrementalChanges(_cipherIds.Keys.ToArray(), _folderIds.ToArray(),
                    _cipherIds.Where(entry => entry.Value.HasValue).ToDictionary(entry => entry.Key, entry => entry.Value!.Value));
            var batch = (_updates, changes, false);
            _updates = VaultServerUpdate.None;
            _fullVault = false;
            _cipherIds.Clear();
            _folderIds.Clear();
            return batch;
        }
    }
}

internal sealed class VaultNotificationClient(HttpMessageInvoker? http = null)
{
    private static readonly HttpMessageInvoker SecureHttp = new(new SocketsHttpHandler
    {
        AllowAutoRedirect = false,
        UseCookies = false,
    });
    private static readonly TimeSpan ConnectTimeout = TimeSpan.FromSeconds(15);

    internal static Uri HubUri(AccountProfile account) => new(NotificationBase(account) + "/hub");

    internal static Uri DeviceApprovalHubUri(AccountProfile account, Guid request) =>
        new(NotificationBase(account) + $"/anonymous-hub?token={request:D}");

    private static string NotificationBase(AccountProfile account)
    {
        if (!account.IsValid()) throw new ArgumentException("Invalid notification environment.", nameof(account));
        return account.Server switch
        {
            AccountServer.UnitedStates => "https://notifications.bitwarden.com",
            AccountServer.Europe => "https://notifications.bitwarden.eu",
            _ => account.Endpoints?.Notifications ?? account.ServerUrl + "/notifications",
        };
    }

    internal async Task WatchDeviceApprovalAsync(AccountProfile account, Guid request, DeviceApprovalSignal signal,
        CancellationToken cancellation)
    {
        if (request == Guid.Empty) throw new ArgumentException(nameof(request));
        var closed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var connection = CreateConnection(DeviceApprovalHubUri(account, request), token: null);
        connection.Closed += _ => { closed.TrySetResult(); return Task.CompletedTask; };
        using var subscription = connection.On<PushMessage>(VaultNotificationProtocol.DeviceApproval, message =>
        {
            if (!cancellation.IsCancellationRequested && message.Type == 16 && message.Payload.ItemId == request)
                signal.Pulse();
        });
        try
        {
            using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation))
            {
                deadline.CancelAfter(ConnectTimeout);
                await connection.StartAsync(deadline.Token).ConfigureAwait(false);
            }
            cancellation.ThrowIfCancellationRequested();
            signal.SetConnected(true);
            await closed.Task.WaitAsync(cancellation).ConfigureAwait(false);
        }
        catch (Exception error) when (error is HttpRequestException or WebSocketException or IOException or OperationCanceledException)
        {
            // The identity-server read continues on its normal cadence if push is unavailable.
        }
        finally { signal.SetConnected(false); }
    }

    private HubConnection CreateConnection(Uri hub, string? token)
    {
        var builder = new HubConnectionBuilder()
            .WithUrl(hub, options =>
            {
                options.Transports = HttpTransportType.WebSockets;
                options.SkipNegotiation = true;
                options.TransportMaxBufferSize = VaultNotificationProtocol.MaxFrameSize;
                options.ApplicationMaxBufferSize = VaultNotificationProtocol.MaxFrameSize;
                options.WebSocketFactory = (_, stop) => ConnectAsync(hub, token, stop);
            });
        builder.Services.AddSingleton<IHubProtocol, VaultNotificationProtocol>();
        return builder.Build();
    }

    internal async Task ListenAsync(AccountProfile account, Guid user, Guid device, Func<string?> accessToken,
        Action<VaultNotification> onUpdate, bool catchUp, CancellationToken cancellation)
    {
        var hub = HubUri(account);
        string? rejectedToken = null;
        var reconnectDelay = 5;
        try
        {
            while (!cancellation.IsCancellationRequested && accessToken() is { Length: > 0 } token)
            {
                var connected = Stopwatch.GetTimestamp();
                var closed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                await using (var connection = CreateConnection(hub, token))
                {
                    connection.Closed += _ => { closed.TrySetResult(); return Task.CompletedTask; };
                    using var subscription = connection.On<PushMessage>(VaultNotificationProtocol.AccountUpdate, message =>
                    {
                        if (cancellation.IsCancellationRequested) return;
                        var update = message.GetUpdate(user, device);
                        if (update.Update != VaultServerUpdate.None) onUpdate(update);
                    });
                    try
                    {
                        using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation))
                        {
                            deadline.CancelAfter(ConnectTimeout);
                            await connection.StartAsync(deadline.Token).ConfigureAwait(false);
                        }
                        cancellation.ThrowIfCancellationRequested();
                        if (catchUp) onUpdate(new(VaultServerUpdate.Vault | VaultServerUpdate.Sends | VaultServerUpdate.DeviceLogin));
                        catchUp = true;
                        rejectedToken = null;
                        connected = Stopwatch.GetTimestamp();
                        await closed.Task.WaitAsync(cancellation).ConfigureAwait(false);
                    }
                    catch (Exception e) when (e is HttpRequestException or WebSocketException or IOException or OperationCanceledException)
                    {
                        cancellation.ThrowIfCancellationRequested();
                        if (e is HttpRequestException { StatusCode: HttpStatusCode.Unauthorized } && rejectedToken != token)
                        {
                            rejectedToken = token;
                            onUpdate(new(VaultServerUpdate.Vault));
                        }
                    }
                }
                if (Stopwatch.GetElapsedTime(connected) >= TimeSpan.FromMinutes(1)) reconnectDelay = 5;
                await Task.Delay(TimeSpan.FromSeconds(reconnectDelay + Random.Shared.NextDouble()), cancellation).ConfigureAwait(false);
                reconnectDelay = Math.Min(300, reconnectDelay * 2);
            }
        }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested) { }
    }

    private async ValueTask<WebSocket> ConnectAsync(Uri hub, string? token, CancellationToken cancellation)
    {
        var socket = new ClientWebSocket();
        try
        {
            socket.Options.CollectHttpResponseDetails = true;
            if (token is not null) socket.Options.SetRequestHeader("Authorization", "Bearer " + token);
            var target = new UriBuilder(hub) { Scheme = "wss", Port = hub.IsDefaultPort ? -1 : hub.Port };
            await socket.ConnectAsync(target.Uri, http ?? SecureHttp, cancellation).ConfigureAwait(false);
            return new VaultNotificationSocket(socket);
        }
        catch (WebSocketException e)
        {
            var status = socket.HttpStatusCode;
            socket.Dispose();
            throw new HttpRequestException("The vault notification connection could not be opened.", e, status == 0 ? null : status);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }
}
