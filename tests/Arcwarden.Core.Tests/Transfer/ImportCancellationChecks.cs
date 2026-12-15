using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Arcwarden.Core;

internal static class ImportCancellationChecks
{
    private static readonly byte[] Data = Encoding.UTF8.GetBytes(
        "name,url,username,password\nSynthetic login,https://login.invalid/,fixture,synthetic import credential");

    internal static async Task RunAsync()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using var endpoint = new ImportEndpoint();
        using var http = new HttpClient(endpoint);
        var snapshot = JsonSerializer.SerializeToElement(new { profile = new { id = endpoint.UserId, email = "import@example.invalid" }, ciphers = Array.Empty<object>() });
        using var vault = new VaultSession(new BitwardenClient(http),
            new AccountProfile(Guid.NewGuid(), "import@example.invalid", AccountServer.SelfHosted, "https://cancel-import.invalid"),
            "fixture-token", null, new VaultSnapshot(endpoint.UserId, snapshot), RandomNumberGenerator.GetBytes(64), "fixture-envelope");
        using var queuedCancel = CancellationTokenSource.CreateLinkedTokenSource(deadline.Token);
        var sync = vault.SyncAsync(deadline.Token);
        await endpoint.SyncStarted.Task.WaitAsync(deadline.Token);
        try
        {
            var waiting = vault.ImportBackupAsync(Data, VaultImportFormat.BrowserCsv, null, queuedCancel.Token);
            queuedCancel.Cancel();
            try
            {
                await waiting.WaitAsync(deadline.Token);
                throw new InvalidOperationException("Canceled queued import completed.");
            }
            catch (OperationCanceledException canceled) when (canceled.CancellationToken == queuedCancel.Token) { }
            Require(endpoint.Posts == 0, "Canceling an import queued behind sync sends no upload.");
        }
        finally { endpoint.ReleaseSync.TrySetResult(); }
        await sync;

        using var sentCancel = CancellationTokenSource.CreateLinkedTokenSource(deadline.Token);
        var sending = vault.ImportBackupAsync(Data, VaultImportFormat.BrowserCsv, null, sentCancel.Token);
        await endpoint.UploadStarted.Task.WaitAsync(deadline.Token);
        sentCancel.Cancel();
        try
        {
            await sending.WaitAsync(deadline.Token);
            throw new InvalidOperationException("Canceled upload did not report an uncertain outcome.");
        }
        catch (VaultImportUnconfirmedException failure) when (failure.InnerException is OperationCanceledException) { }

        Require(endpoint.Posts == 1 && endpoint.SawEncryptedPayload, "A canceled upload is attempted once with an encrypted request.");
        endpoint.AcceptUploads = true;
        Require(await vault.ImportBackupAsync(Data, VaultImportFormat.BrowserCsv, null, deadline.Token) == 1
            && endpoint.Posts == 2, "The sync semaphore is released and subsequent explicit imports can complete.");
        Console.WriteLine("PASS: queued import cancellation, uncertain in-flight upload, encrypted request and sync gate release.");
    }

    private static void Require(bool result, string message)
    {
        if (!result) throw new InvalidOperationException(message);
    }

    private sealed class ImportEndpoint : HttpMessageHandler
    {
        internal Guid UserId { get; } = Guid.NewGuid();
        internal TaskCompletionSource SyncStarted { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal TaskCompletionSource ReleaseSync { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal TaskCompletionSource UploadStarted { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal bool AcceptUploads { get; set; }
        internal bool SawEncryptedPayload { get; private set; }
        internal int Posts { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellation)
        {
            switch (request.RequestUri?.AbsolutePath)
            {
                case "/api/sync" when request.Method == HttpMethod.Get:
                    SyncStarted.TrySetResult();
                    await ReleaseSync.Task.WaitAsync(cancellation);
                    var json = JsonSerializer.Serialize(new { profile = new { id = UserId, email = "import@example.invalid" }, ciphers = Array.Empty<object>() });
                    return new(HttpStatusCode.OK) { Content = new StringContent(json, Encoding.UTF8, "application/json") };
                case "/api/ciphers/import" when request.Method == HttpMethod.Post:
                    var payload = await request.Content!.ReadAsStringAsync(cancellation);
                    SawEncryptedPayload = payload.Contains("\"ciphers\"", StringComparison.Ordinal)
                        && !payload.Contains("synthetic import credential", StringComparison.Ordinal);
                    Posts++;
                    UploadStarted.TrySetResult();
                    if (!AcceptUploads) await Task.Delay(Timeout.Infinite, cancellation);
                    return new(HttpStatusCode.NoContent);
                default:
                    throw new InvalidOperationException("Unexpected test endpoint.");
            }
        }
    }
}
