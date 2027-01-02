using System.Buffers;
using System.Collections.Concurrent;
using System.Net;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Threading.Channels;
using Arcwarden;
using Arcwarden.Core;
using MessagePack;
using MessagePack.Resolvers;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.SignalR;
using Microsoft.AspNetCore.SignalR.Protocol;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

internal static class VaultNotificationChecks
{
    private const string Token = "synthetic-notification-token";
    private const string RejectedToken = "synthetic-expired-token";
    private const string HubPath = "/notifications/hub";
    private const string VaultwardenPath = "/vaultwarden/hub";
    private const string Receive = "ReceiveMessage";
    private const string ApprovalPath = "/notifications/anonymous-hub";
    private const string ReceiveApproval = "AuthRequestResponseRecieved";

    internal static async Task RunAsync()
    {
        CheckWireFrames();
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=Arcwarden notification fixture", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder();
        names.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(names.Build());
        using var ephemeral = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddHours(1));
        // Schannel needs an imported key to act as a TLS server. The fixture never adds it to a trust store.
        var pkcs12 = ephemeral.Export(X509ContentType.Pkcs12);
        using var cert = X509CertificateLoader.LoadPkcs12(pkcs12, null);
        CryptographicOperations.ZeroMemory(pkcs12);
        using var trustedFixture = new HttpMessageInvoker(new SocketsHttpHandler
        {
            UseCookies = false,
            UseProxy = false,
            AllowAutoRedirect = false,
            SslOptions = new()
            {
                RemoteCertificateValidationCallback = (_, presented, _, _) => presented is not null
                    && cert.GetCertHashString(HashAlgorithmName.SHA256) == presented.GetCertHashString(HashAlgorithmName.SHA256),
            },
        });

        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(options =>
            options.Listen(IPAddress.Loopback, 0, endpoint => endpoint.UseHttps(cert)));
        builder.Services.AddSingleton<Connections>();
        builder.Services.AddSignalR().AddMessagePackProtocol(options =>
            options.SerializerOptions = options.SerializerOptions.WithResolver(ContractlessStandardResolver.Instance));
        await using var app = builder.Build();

        var requests = new ConcurrentQueue<(string Path, string Query, string Authorization)>();
        app.UseWebSockets();
        app.Use(async (context, next) =>
        {
            var path = context.Request.Path.Value ?? "";
            requests.Enqueue((path, context.Request.QueryString.Value ?? "", context.Request.Headers.Authorization.ToString()));
            if (path == "/redirect/hub")
            {
                context.Response.StatusCode = (int)HttpStatusCode.TemporaryRedirect;
                context.Response.Headers.Location = "/trap";
            }
            else if (path == ApprovalPath && context.Request.Headers.Authorization.Count == 0 &&
                Guid.TryParse(context.Request.Query["token"], out _))
                await next(context);
            else if (path is not (HubPath or VaultwardenPath) || context.Request.Headers.Authorization != "Bearer " + Token)
                context.Response.StatusCode = (int)HttpStatusCode.Unauthorized;
            else await next(context);
        });
        app.MapHub<TestHub>(HubPath);
        app.MapHub<TestHub>(ApprovalPath);
        var user = Guid.NewGuid();
        var cipher = Guid.NewGuid();
        app.MapGet(VaultwardenPath, async (HttpContext context) =>
        {
            if (!context.WebSockets.IsWebSocketRequest)
            {
                context.Response.StatusCode = (int)HttpStatusCode.BadRequest;
                return;
            }
            using var socket = await context.WebSockets.AcceptWebSocketAsync();
            var handshakeBytes = new byte[256];
            var handshake = await socket.ReceiveAsync(handshakeBytes.AsMemory(), context.RequestAborted);
            Check(handshake.MessageType == WebSocketMessageType.Text && handshake.EndOfMessage
                && handshake.Count > 1 && handshakeBytes[handshake.Count - 1] == 0x1e,
                "Vaultwarden uses WebSocket text for the initial JSON handshake.");
            using var requestMessage = JsonDocument.Parse(handshakeBytes.AsMemory(0, handshake.Count - 1));
            Check(requestMessage.RootElement.Text("protocol") == "messagepack" && requestMessage.RootElement.Number("version") == 1,
                "Vaultwarden expects MessagePack protocol version 1.");
            var frame = VaultwardenInvocation(Receive, user, cipher);
            await socket.SendAsync(new byte[] { 0x7b, 0x7d, 0x1e }.AsMemory(), WebSocketMessageType.Binary, true, context.RequestAborted);
            await socket.SendAsync(frame.AsMemory(0, 1), WebSocketMessageType.Binary, false, context.RequestAborted);
            await socket.SendAsync(frame.AsMemory(1), WebSocketMessageType.Binary, true, context.RequestAborted);
            await socket.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, null, context.RequestAborted);
        });
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(40));
        var cancellation = timeout.Token;
        await app.StartAsync(cancellation);
        var address = app.Urls.Single();
        using (var probe = new HttpRequestMessage(HttpMethod.Get, address + "/probe"))
        using (var response = await trustedFixture.SendAsync(probe, cancellation))
            Check(response.StatusCode == HttpStatusCode.Unauthorized, "TLS fixture responds over the pinned loopback endpoint.");
        requests.Clear();
        var email = "push-fixture@example.invalid";
        var account = new AccountProfile(Guid.NewGuid(), email, AccountServer.SelfHosted, address);
        var other = Guid.NewGuid();
        var organization = Guid.NewGuid();
        var device = Guid.NewGuid();
        var connections = app.Services.GetRequiredService<Connections>().Opened.Reader;
        var hub = app.Services.GetRequiredService<IHubContext<TestHub>>();
        var client = new VaultNotificationClient(trustedFixture);

        Check(VaultNotificationClient.HubUri(account).AbsoluteUri == address + HubPath
            && VaultNotificationClient.HubUri(account with { ServerUrl = address + "/tenant" }).AbsoluteUri == address + "/tenant" + HubPath
            && VaultNotificationClient.HubUri(account with { Server = AccountServer.UnitedStates, ServerUrl = "https://vault.bitwarden.com" }).Host
                == "notifications.bitwarden.com"
            && VaultNotificationClient.HubUri(account with { Server = AccountServer.Europe, ServerUrl = "https://vault.bitwarden.eu" }).Host
                == "notifications.bitwarden.eu", "Notification targets follow the region and custom server base.");

        var selectedEndpoint = account with { Endpoints = new(Notifications: address + "/redirect") };
        Check(VaultNotificationClient.HubUri(selectedEndpoint).AbsoluteUri == address + "/redirect/hub"
            && !(new ServerOverrides(Notifications: "http://example.invalid")).TryNormalize(out _),
            "Custom notification endpoints are normalized as HTTPS.");
        using (var redirect = new CancellationTokenSource(TimeSpan.FromSeconds(4)))
        {
            await client.ListenAsync(selectedEndpoint, user, device, () => Token,
                _ => throw new InvalidOperationException("A redirect cannot reach the notification callback."), false, redirect.Token);
            Check(requests.Any(item => item.Path == "/redirect/hub") && !requests.Any(item => item.Path == "/trap"),
                "Socket redirects are rejected before making a follow-up request. Requests: "
                    + string.Join(", ", requests.Select(item => item.Path)));
        }

        var updates = Channel.CreateUnbounded<VaultNotification>();
        CheckBatch(cipher);
        using (var listener = CancellationTokenSource.CreateLinkedTokenSource(cancellation))
        {
            var task = client.ListenAsync(account, user, device, () => Token, update => updates.Writer.TryWrite(update), false, listener.Token);
            try
            {
                var first = await connections.ReadAsync(cancellation);
                await Send(first, 0, device, user);
                await Send(first, 0, null, other);
                await Send(first, 11, null, other);
                await Send(first, 15, null, user);
                await hub.Clients.Client(first.ConnectionId).SendAsync(Receive,
                    new { Type = 0, Payload = new { UserId = "malformed" } }, cancellation);
                await Send(first, 1, null, user);
                await Send(first, 0, null, user, id: cipher.ToString());
                await Send(first, 1, null, other, id: cipher.ToString(), organization: organization);
                await Send(first, 0, null, null, id: cipher.ToString(), organization: organization);
                await hub.Clients.Client(first.ConnectionId).SendAsync(Receive, new
                {
                    Type = 0,
                    Payload = JsonSerializer.Serialize(new { Id = cipher, OrganizationId = organization }),
                }, cancellation);
                await hub.Clients.Client(first.ConnectionId).SendAsync(Receive, new
                {
                    Type = 0,
                    Payload = new { Id = cipher.ToString(), OrganizationId = organization.ToString(), CollectionIds = new[] { Guid.NewGuid().ToString() } },
                }, cancellation);
                await hub.Clients.Client(first.ConnectionId).SendAsync(Receive, new
                {
                    Type = 0,
                    Payload = JsonSerializer.Serialize(new { Id = cipher, OrganizationId = "invalid" }),
                }, cancellation);
                await hub.Clients.Client(first.ConnectionId).SendAsync(Receive,
                    new { Type = 1, Payload = JsonSerializer.Serialize(new { UserId = user, Id = cipher }) }, cancellation);
                await Send(first, 17, null, null);
                await Send(first, 13, null, user);
                await hub.Clients.Client(first.ConnectionId).SendAsync(Receive,
                    new { type = 9, payload = JsonSerializer.Serialize(new { userId = user }) }, cancellation);
                await Send(first, 11, null, user, reason: 1);
                await Send(first, 11, null, user);
                foreach (var expected in new VaultNotification[]
                {
                    new(VaultServerUpdate.Vault), new(VaultServerUpdate.Vault, cipher),
                    new(VaultServerUpdate.Vault, cipher, CipherOrganization: organization),
                    new(VaultServerUpdate.Vault, cipher, CipherOrganization: organization),
                    new(VaultServerUpdate.Vault), new(VaultServerUpdate.Vault), new(VaultServerUpdate.Vault, cipher),
                    new(VaultServerUpdate.Vault), new(VaultServerUpdate.Sends),
                    new(VaultServerUpdate.Vault), new(VaultServerUpdate.Vault), new(VaultServerUpdate.SignOut),
                })
                    Check(await updates.Reader.ReadAsync(cancellation) == expected,
                        "Only the selected account's supported remote events trigger an update.");
                Check(!updates.Reader.TryRead(out _), "Unrecognized events produce no effect.");

                first.Abort();
                var next = await connections.ReadAsync(cancellation);
                Check(next.ConnectionId != first.ConnectionId, "A dropped socket reconnects.");
                Check(await updates.Reader.ReadAsync(cancellation) == new VaultNotification(VaultServerUpdate.Vault | VaultServerUpdate.Sends | VaultServerUpdate.DeviceLogin),
                    "Reconnection refreshes missed vault, Send, and device login changes.");
            }
            finally
            {
                listener.Cancel();
                await task;
            }
        }

        string currentToken = RejectedToken;
        using (var listener = CancellationTokenSource.CreateLinkedTokenSource(cancellation))
        {
            var refreshes = 0;
            var task = client.ListenAsync(account, user, device, () => Volatile.Read(ref currentToken), update =>
            {
                if (update != new VaultNotification(VaultServerUpdate.Vault)) return;
                Interlocked.Increment(ref refreshes);
                Volatile.Write(ref currentToken, Token);
            }, false, listener.Token);
            try
            {
                _ = await connections.ReadAsync(cancellation);
                Check(refreshes == 1 && requests.Any(item => item.Authorization == "Bearer " + RejectedToken),
                    "An expired access token requests one authenticated refresh before retrying with the replacement.");
            }
            finally
            {
                listener.Cancel();
                await task;
            }
        }

        Check(requests.All(item => item.Query.Length == 0
            && (item.Authorization == "Bearer " + Token || item.Authorization == "Bearer " + RejectedToken)),
            "The notification token travels in the authorization header only.");
        requests.Clear();
        var approvalId = Guid.NewGuid();
        Check(VaultNotificationClient.DeviceApprovalHubUri(account, approvalId).AbsoluteUri ==
            address + ApprovalPath + "?token=" + approvalId.ToString("D"),
            "Device approval uses the selected server's anonymous hub.");
        using (var signal = new DeviceApprovalSignal())
        using (var watcher = CancellationTokenSource.CreateLinkedTokenSource(cancellation))
        {
            var task = client.WatchDeviceApprovalAsync(account, approvalId, signal, watcher.Token);
            try
            {
                var incoming = await connections.ReadAsync(cancellation);
                await signal.WaitAsync(TimeSpan.FromMinutes(1), cancellation).WaitAsync(TimeSpan.FromSeconds(2), cancellation);
                Check(requests.TryDequeue(out var requestInfo) && requestInfo.Path == ApprovalPath &&
                    requestInfo.Query == "?token=" + approvalId.ToString("D") && requestInfo.Authorization.Length == 0,
                    "Anonymous push conveys only the request ID, with no account credential or access code.");
                var approvalClient = hub.Clients.Client(incoming.ConnectionId);
                await approvalClient.SendAsync(ReceiveApproval, new { Type = 16, Payload = new { Id = Guid.NewGuid() } }, cancellation);
                await approvalClient.SendAsync(ReceiveApproval, new { Type = 15, Payload = new { Id = approvalId } }, cancellation);
                using (var noWakeup = new CancellationTokenSource(TimeSpan.FromMilliseconds(250)))
                {
                    try
                    {
                        await signal.WaitAsync(TimeSpan.FromMinutes(1), noWakeup.Token);
                        throw new InvalidOperationException("A foreign request or event type woke a login attempt.");
                    }
                    catch (OperationCanceledException) when (noWakeup.IsCancellationRequested) { }
                }
                await approvalClient.SendAsync(ReceiveApproval,
                    new { Type = 16, Payload = JsonSerializer.Serialize(new { Id = approvalId }) }, cancellation);
                await signal.WaitAsync(TimeSpan.FromMinutes(1), cancellation).WaitAsync(TimeSpan.FromSeconds(2), cancellation);
                incoming.Abort();
                await task.WaitAsync(TimeSpan.FromSeconds(3), cancellation);
                await signal.WaitAsync(TimeSpan.FromMinutes(1), cancellation).WaitAsync(TimeSpan.FromSeconds(2), cancellation);
                await signal.WaitAsync(TimeSpan.Zero, cancellation);
            }
            finally
            {
                watcher.Cancel();
                await task;
            }
        }
        Console.WriteLine("PASS: anonymous device approval over TLS, request and event filtering, and immediate return to polling after a dropped connection.");
        var versionOne = Channel.CreateUnbounded<VaultNotification>();
        using (var vaultwarden = CancellationTokenSource.CreateLinkedTokenSource(cancellation))
        {
            var endpoint = account with { Endpoints = new(Notifications: address + "/vaultwarden") };
            var listener = client.ListenAsync(endpoint, user, device, () => Token, update => versionOne.Writer.TryWrite(update),
                false, vaultwarden.Token);
            try
            {
                Check(await versionOne.Reader.ReadAsync(cancellation).AsTask().WaitAsync(TimeSpan.FromSeconds(4), cancellation)
                    == new VaultNotification(VaultServerUpdate.Vault, cipher),
                    "A strict Vaultwarden handshake delivers a fragmented binary invocation over TLS.");
            }
            finally
            {
                vaultwarden.Cancel();
                await listener;
            }
        }
        Console.WriteLine("PASS: Vaultwarden-compatible TLS WebSocket with a text handshake and fragmented binary notifications.");
        await app.StopAsync(cancellation);
        Console.WriteLine("PASS: native SignalR TLS transport, endpoint validation, bounded typed MessagePack notifications, account/device filtering, Send, revocation, token renewal, reconnect, cancellation and redirect rejection.");

        Task Send(HubCallerContext connection, int type, Guid? context, Guid? target,
            int? reason = null, string? id = null, Guid? organization = null) =>
            hub.Clients.Client(connection.ConnectionId).SendAsync(Receive, new
            {
                Type = type,
                ContextId = context?.ToString(),
                Payload = new { UserId = target?.ToString(), Reason = reason, Id = id, OrganizationId = organization?.ToString() },
            }, cancellation);
    }

    private static void CheckWireFrames()
    {
        var protocol = new VaultNotificationProtocol();
        var binder = new NotificationBinder();
        var user = Guid.NewGuid();
        var id = Guid.NewGuid();
        Check(protocol.Name == "messagepack" && protocol.Version == 1 && !protocol.IsVersionSupported(2),
            "Vaultwarden expects the MessagePack version 1 handshake.");
        Check(protocol.GetMessageBytes(PingMessage.Instance).Span.SequenceEqual(new byte[] { 2, 0x91, 6 }),
            "The client emits a standard framed SignalR ping.");

        var valid = VaultwardenInvocation(Receive, user, id);
        var part = new ReadOnlySequence<byte>(valid.AsMemory(0, valid.Length - 1));
        Check(!protocol.TryParseMessage(ref part, binder, out _) && part.Length == valid.Length - 1,
            "An incomplete invocation remains buffered for the next read.");
        var stream = new ReadOnlySequence<byte>([ .. VaultwardenInvocation("Unregistered", user, id), .. VaultwardenInvocation(Receive, user, id, tooDeep: true),
            .. valid, .. protocol.GetMessageBytes(PingMessage.Instance).Span ]);
        Check(protocol.TryParseMessage(ref stream, binder, out var message)
            && message is InvocationMessage { Target: Receive, Arguments: [VaultNotificationProtocol.PushMessage notice] }
            && notice.GetUpdate(user, Guid.NewGuid()) == new VaultNotification(VaultServerUpdate.Vault, id),
            "The parser skips unrelated and overly nested frames, then reads the Vaultwarden five-field invocation.");
        Check(protocol.TryParseMessage(ref stream, binder, out message) && message is PingMessage && stream.IsEmpty,
            "A coalesced ping remains readable after the invocation.");
        var userFieldsNotice = new VaultNotificationProtocol.PushMessage(30, null,
            new VaultNotificationProtocol.PushPayload(user, null, id, false));
        Check(userFieldsNotice.GetUpdate(user, Guid.NewGuid()) == new VaultNotification(VaultServerUpdate.Vault),
            "NotificationType.SyncCipherUserFields (30) triggers a vault refresh.");
        var oversized = new ReadOnlySequence<byte>(new byte[] { 0x81, 0x80, 0x04 });
        try
        {
            protocol.TryParseMessage(ref oversized, binder, out _);
            throw new InvalidOperationException("The notification frame limit was not enforced.");
        }
        catch (InvalidDataException) { }
        Console.WriteLine("PASS: Vaultwarden MessagePack v1 framing, partial and coalesced packets, bounded nested fields, and oversized-frame rejection.");
    }

    private static byte[] VaultwardenInvocation(string target, Guid user, Guid id, bool tooDeep = false)
    {
        var payload = new ArrayBufferWriter<byte>();
        var writer = new MessagePackWriter(payload);
        writer.WriteArrayHeader(5);
        writer.Write(1);
        writer.WriteMapHeader(0);
        writer.WriteNil();
        writer.Write(target);
        writer.WriteArrayHeader(1);
        writer.WriteMapHeader(4);
        writer.Write("Type");
        writer.Write(0);
        writer.Write("ContextId");
        writer.WriteNil();
        writer.Write("Payload");
        writer.WriteMapHeader(2);
        writer.Write("UserId");
        writer.Write(user.ToString());
        writer.Write("Id");
        writer.Write(id.ToString());
        writer.Write("Unrecognized");
        for (var i = 0; i < (tooDeep ? 17 : 2); i++) writer.WriteArrayHeader(1);
        writer.Write("An unknown field can contain nested values.");
        writer.Flush();
        var frame = new List<byte>();
        var length = payload.WrittenCount;
        while (length >= 128)
        {
            frame.Add((byte)((length & 127) | 128));
            length >>= 7;
        }
        frame.Add((byte)length);
        frame.AddRange(payload.WrittenSpan);
        return frame.ToArray();
    }

    private sealed class NotificationBinder : IInvocationBinder
    {
        public IReadOnlyList<Type> GetParameterTypes(string methodName) => [typeof(VaultNotificationProtocol.PushMessage)];
        public Type GetReturnType(string invocationId) => throw new NotSupportedException();
        public Type GetStreamItemType(string streamId) => throw new NotSupportedException();
    }

    private static void CheckBatch(Guid cipher)
    {
        var pending = new VaultNotificationBatch();
        Check(pending.Add(new(VaultServerUpdate.DeviceLogin))
            && !pending.Add(new(VaultServerUpdate.Sends))
            && pending.Take(deferSync: true) == (VaultServerUpdate.DeviceLogin, null, true)
            && pending.Take(deferSync: true) == (VaultServerUpdate.None, null, true)
            && pending.Take() == (VaultServerUpdate.Sends, null, false),
            "Device requests can be serviced without draining queued Sync or Send updates.");
        Check(pending.Add(new(VaultServerUpdate.Vault, cipher))
            && !pending.Add(new(VaultServerUpdate.Vault, cipher))
            && !pending.Add(new(VaultServerUpdate.Sends)), "Only the first notification schedules a batch.");
        var folder = Guid.NewGuid();
        pending.Add(new(VaultServerUpdate.Vault, FolderId: folder));
        pending.Add(new(VaultServerUpdate.Vault, FolderId: folder));
        var (updates, changes, deferred) = pending.Take();
        Check(updates == (VaultServerUpdate.Vault | VaultServerUpdate.Sends)
            && changes is { CipherIds: [var id], FolderIds: [var folderId] } && id == cipher && folderId == folder && !deferred,
            "The batch deduplicates item and folder IDs and preserves Send updates.");
        var organization = Guid.NewGuid();
        var shared = new VaultNotification(VaultServerUpdate.Vault, cipher, CipherOrganization: organization);
        Check(pending.Add(shared) && !pending.Add(shared)
            && pending.Take().Changes is { CipherIds: [var sharedId] } sharedBatch
            && sharedId == cipher && sharedBatch.OrganizationFor(cipher) == organization,
            "Batched organization notifications retain and deduplicate the owner hint.");
        pending.Add(shared);
        pending.Add(new(VaultServerUpdate.Vault, cipher));
        Check(pending.Take() == (VaultServerUpdate.Vault, null, false),
            "Conflicting organization and personal hints force a full sync.");
        pending.Add(new(VaultServerUpdate.Vault, cipher));
        pending.Add(new(VaultServerUpdate.Vault));
        Check(pending.Take() == (VaultServerUpdate.Vault, null, false), "Full sync overrides any pending item updates.");
        for (var index = 0; index <= VaultSession.IncrementalChangeBatchLimit; index++)
            pending.Add(new(VaultServerUpdate.Vault, Guid.NewGuid()));
        Check(pending.Take() == (VaultServerUpdate.Vault, null, false) && pending.Take() == (VaultServerUpdate.None, null, false),
            "A large burst coalesces into a bounded full refresh and resets the batch.");
    }

    private static void Check(bool result, string error)
    {
        if (!result) throw new InvalidOperationException(error);
    }

    public sealed class Connections
    {
        public Channel<HubCallerContext> Opened { get; } = Channel.CreateUnbounded<HubCallerContext>();
    }

    public sealed class TestHub(Connections connections) : Hub
    {
        public override Task OnConnectedAsync()
        {
            connections.Opened.Writer.TryWrite(Context);
            return base.OnConnectedAsync();
        }
    }
}
