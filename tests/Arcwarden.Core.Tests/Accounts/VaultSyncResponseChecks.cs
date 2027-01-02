using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text;
using Arcwarden.Core;

internal static class VaultSyncResponseChecks
{
    internal static async Task RunAsync()
    {
        var user = Guid.NewGuid();
        var account = new AccountProfile(Guid.NewGuid(), "sync@example.invalid", AccountServer.SelfHosted, "https://sync.invalid");
        var json = Encoding.UTF8.GetBytes($$"""{"profile":{"id":"{{user}}","email":"sync@example.invalid"},"ciphers":[]}""");
        var maximumBytes = json.Length;
        var current = new HttpResponseMessage(HttpStatusCode.OK) { Content = new StreamOnlyContent(new MemoryStream(json)) };
        using var http = new HttpClient(new FixtureHandler(() => current))
        {
            MaxResponseContentBufferSize = maximumBytes,
            Timeout = TimeSpan.FromSeconds(2),
        };
        var client = new BitwardenClient(http);
        Task<VaultSnapshot> Fetch(CancellationToken token = default) => client.FetchVaultAsync(account, "fixture-token", token);
        Check(current.Content.Headers.ContentLength is null, "Fixture must represent chunked or unknown-length sync");
        Check((await Fetch()).UserId == user, "A streamed sync body at the limit is accepted without buffering");

        current = new(HttpStatusCode.OK) { Content = new StreamOnlyContent(new MemoryStream(json)) };
        current.Content.Headers.ContentLength = json.Length;
        Check((await Fetch()).UserId == user, "A declared-length sync response is parsed from its exact-size buffer");

        foreach (var encoding in new[] { "br", "gzip" })
        {
            var document = Encoding.UTF8.GetBytes($$"""{"profile":{"id":"{{user}}","email":"sync@example.invalid"},"ciphers":[],"padding":"{{new string('a', 4096)}}"}""");
            using var sessionHttp = new HttpClient(new FixtureHandler(() => current))
            {
                MaxResponseContentBufferSize = document.Length,
                Timeout = TimeSpan.FromSeconds(2),
            };
            var compressedClient = new BitwardenClient(sessionHttp);
            Task<VaultSnapshot> FetchCompressed() => compressedClient.FetchVaultAsync(account, "fixture-token", default);
            current = Compress(document, encoding);
            Check(current.Content.Headers.ContentLength < document.Length && (await FetchCompressed()).UserId == user,
                $"A valid {encoding} response is streamed at the decoded size limit");
            current = Compress([.. document, (byte)' '], encoding);
            await ExpectAsync<HttpRequestException>(() => FetchCompressed());
            current = Compress(document[..^1], encoding);
            var malformed = await ExpectAsync<BitwardenException>(() => FetchCompressed());
            Check(malformed.Problem == BitwardenProblem.InvalidServerResponse, "Decoded JSON is still validated");
        }

        var oversized = json.Append((byte)' ').ToArray();
        current = new(HttpStatusCode.OK) { Content = new StreamOnlyContent(new MemoryStream(oversized)) };
        current.Content.Headers.ContentLength = json.Length;
        await ExpectAsync<HttpRequestException>(() => Fetch());
        current = new(HttpStatusCode.OK) { Content = new StreamOnlyContent(new MemoryStream(oversized)) };
        await ExpectAsync<HttpRequestException>(() => Fetch());
        current = new(HttpStatusCode.OK) { Content = new StreamOnlyContent(new MemoryStream(oversized)) };
        current.Content.Headers.ContentLength = oversized.Length;
        await ExpectAsync<HttpRequestException>(() => Fetch());
        current = new(HttpStatusCode.OK) { Content = new StreamOnlyContent(new MemoryStream(json[..^1])) };
        var invalid = await ExpectAsync<BitwardenException>(() => Fetch());
        Check(invalid.Problem == BitwardenProblem.InvalidServerResponse, "A partial JSON snapshot is rejected");

        current = new(HttpStatusCode.Unauthorized) { Content = new StreamOnlyContent(new SlowStream()) };
        var unauthorized = await ExpectAsync<BitwardenException>(() => Fetch());
        Check(unauthorized.Problem == BitwardenProblem.SessionExpired, "Unauthorized sync is classified before reading the body");

        using var blocked = new SlowStream();
        current = new(HttpStatusCode.OK) { Content = new StreamOnlyContent(blocked) };
        using var cancelled = new CancellationTokenSource();
        var pending = Fetch(cancelled.Token);
        await blocked.Started.Task.WaitAsync(TimeSpan.FromSeconds(3));
        cancelled.Cancel();
        await ExpectAsync<OperationCanceledException>(() => pending);

        using var timedOut = new SlowStream();
        current = new(HttpStatusCode.OK) { Content = new StreamOnlyContent(timedOut) };
        await ExpectAsync<OperationCanceledException>(() => Fetch());
        Check(timedOut.Started.Task.IsCompletedSuccessfully, "The sync timeout covers the response body");
        await CheckSessionEpochAsync(account, user, json);
        Console.WriteLine("PASS: streamed sync, Brotli and gzip, decoded byte limits, malformed responses, token cancellation, body timeout, and lock/reunlock isolation.");
    }

    private static HttpResponseMessage Compress(byte[] document, string encoding)
    {
        using var output = new MemoryStream();
        using (Stream encoder = encoding == "gzip"
            ? new GZipStream(output, CompressionLevel.Fastest, leaveOpen: true)
            : new BrotliStream(output, CompressionLevel.Fastest, leaveOpen: true))
            encoder.Write(document);
        var compressed = output.ToArray();
        var content = new StreamOnlyContent(new MemoryStream(compressed));
        content.Headers.ContentEncoding.Add(encoding);
        content.Headers.ContentLength = compressed.Length;
        return new(HttpStatusCode.OK) { Content = content };
    }

    private static async Task CheckSessionEpochAsync(AccountProfile account, Guid user, byte[] json)
    {
        var key = RandomNumberGenerator.GetBytes(64);
        try
        {
            foreach (var fails in new[] { false, true })
            {
                using var handler = new DelayedSyncHandler();
                using var http = new HttpClient(handler);
                var client = new BitwardenClient(http);
                using var document = JsonDocument.Parse(json);
                using var session = new VaultSession(client, account, "fixture-token", null,
                    new VaultSnapshot(user, document.RootElement.Clone()), key.ToArray(), "synthetic-wrapped-key");
                var old = session.SyncAsync(CancellationToken.None);
                await handler.Started.Task.WaitAsync(TimeSpan.FromSeconds(3));
                session.Lock();
                Check(session.Unlock(key), "The fixture unlocks a new session epoch.");
                var revision = session.Revision;
                if (fails)
                {
                    handler.Response.TrySetException(new HttpRequestException("Synthetic delayed failure."));
                    await ExpectAsync<HttpRequestException>(() => old);
                }
                else
                {
                    handler.Response.TrySetResult(new(HttpStatusCode.OK)
                    {
                        Content = new StreamOnlyContent(new MemoryStream(json)),
                    });
                    await old.WaitAsync(TimeSpan.FromSeconds(5));
                }
                Check(session.IsUnlocked && !session.IsOffline && session.Revision == revision,
                    "A response from before lock must neither publish a stale snapshot nor mark the reopened vault offline.");
            }
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    private static async Task<T> ExpectAsync<T>(Func<Task> action) where T : Exception
    {
        try { await action().WaitAsync(TimeSpan.FromSeconds(5)); }
        catch (T error) { return error; }
        throw new InvalidOperationException($"Expected {typeof(T).Name} for the synthetic sync response.");
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    private sealed class FixtureHandler(Func<HttpResponseMessage> response) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Check(request.Method == HttpMethod.Get && request.RequestUri is
                { Host: "sync.invalid", AbsolutePath: "/api/sync", Query: "?excludeDomains=true" }
                && request.Headers.Authorization?.Parameter == "fixture-token"
                && request.Headers.TryGetValues("Bitwarden-Client-Version", out var versions)
                && versions.SequenceEqual([BitwardenClient.ProtocolClientVersion])
                && request.Headers.AcceptEncoding.Select(header => header.Value).ToHashSet().SetEquals(["br", "gzip"]),
                "Synthetic sync uses the normal endpoint and advertises both supported encodings");
            return Task.FromResult(response());
        }
    }

    private sealed class DelayedSyncHandler : HttpMessageHandler
    {
        internal TaskCompletionSource Started { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal TaskCompletionSource<HttpResponseMessage> Response { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Started.TrySetResult();
            return Response.Task.WaitAsync(cancellationToken);
        }
    }

    private sealed class StreamOnlyContent(Stream stream) : HttpContent
    {
        protected override Task<Stream> CreateContentReadStreamAsync() => Task.FromResult(stream);

        protected override Task<Stream> CreateContentReadStreamAsync(CancellationToken cancellationToken) => Task.FromResult(stream);

        protected override Task SerializeToStreamAsync(Stream destination, TransportContext? context) =>
            throw new InvalidOperationException("Sync tried to pre-buffer the response.");

        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }
    }

    private sealed class SlowStream : MemoryStream
    {
        internal TaskCompletionSource Started { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellation = default)
        {
            Started.TrySetResult();
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellation);
            return 0;
        }
    }
}
