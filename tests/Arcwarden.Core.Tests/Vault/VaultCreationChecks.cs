using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Arcwarden;
using Arcwarden.Core;

internal static class VaultCreationChecks
{
    public static async Task RunAsync()
    {
        foreach (var keyBytes in new[] { 32, 64 })
        {
            using var server = new OrganizationChecks.OrganizationServer(keyBytes);
            using var transport = new CreationTransport(server);
            using var http = new HttpClient(transport);
            using var session = server.Open(http);
            for (var type = 1; type <= 8; type++)
            {
                var draft = VaultSession.NewDraft(type);
                var fields = new Dictionary<string, string>(draft.Fields)
                { ["name"] = "Synthetic staged project " + type, ["notes"] = "synthetic new project notes" };
                draft = draft with { Fields = fields, Favorite = true,
                    CustomFields = [new("Synthetic custom field", Value: "synthetic custom value")] };
                var id = await session.CreateItemWithIdAsync(draft, CancellationToken.None);
                Check(id == server.Created && id != Guid.Empty, "Creation must use the server ID, never a name lookup");
                Check(server.LastWrite!["encryptedFor"]?.ToString() == session.UserId.ToString(),
                    "The encrypted record must be bound to the authenticated user.");
                Check(!server.LastWrite!.ToJsonString().Contains("synthetic new project notes"), "Created fields must stay encrypted");
                await session.SyncAsync(CancellationToken.None);
                var saved = session.ReadEditDraft(id)!;
                Check(saved.Type == type && saved.Fields.Keys.Order().SequenceEqual(draft.Fields.Keys.Order()),
                    "New and saved projects must expose the same editable field set for every supported type");
                Check(saved.CustomFields!.Single().Value == "synthetic custom value" && saved.Favorite == true,
                    "Creation must preserve the shared advanced editing options");
            }
            var organizationDraft = VaultSession.NewDraft(2, null, server.Organization, [server.Collection]);
            var owned = await session.CreateItemWithIdAsync(organizationDraft with
            {
                Fields = new Dictionary<string, string>(organizationDraft.Fields) { ["name"] = "Synthetic organization staged project" },
            }, CancellationToken.None);
            Check(owned == server.Created && server.LastPath!.EndsWith("/ciphers/create"), "Organization creation must return its own ID");
            Check(server.LastWrite!["encryptedFor"]?.ToString() == session.UserId.ToString(),
                "Organization creation must be bound to the authenticated member.");
        }

        foreach (var mode in new[] { "missing-id", "empty-id", "existing-id", "wrong-type", "wrong-key", "invalid-json", "server-error", "lost-response", "cancelled-response" })
        {
            using var server = new OrganizationChecks.OrganizationServer();
            using var transport = new CreationTransport(server) { Mode = mode };
            using var http = new HttpClient(transport);
            using var session = server.Open(http);
            var draft = NamedDraft();
            try { await session.CreateItemWithIdAsync(draft, CancellationToken.None); throw new InvalidOperationException("Expected an unconfirmed creation: " + mode); }
            catch (VaultCreationUnconfirmedException) { }
            Check(transport.Creations == 1 && server.Writes == 1, "An uncertain committed creation must not retry automatically: " + mode);
            await session.SyncAsync(CancellationToken.None);
            Check(session.ReadItems().Items.Count(item => item.Name == "Synthetic pending upload") == 1,
                "A lost response must leave exactly one recoverable project: " + mode);
        }
        using (var server = new OrganizationChecks.OrganizationServer())
        using (var transport = new CreationTransport(server) { Mode = "reject" })
        using (var http = new HttpClient(transport))
        using (var session = server.Open(http))
        {
            try { await session.CreateItemWithIdAsync(NamedDraft(), CancellationToken.None); throw new InvalidOperationException("Expected an explicit server rejection"); }
            catch (HttpRequestException error) when (error.StatusCode == HttpStatusCode.BadRequest) { }
            Check(server.Writes == 0, "A rejected request must not be treated as an accepted creation");
            using var cancelled = new CancellationTokenSource();
            cancelled.Cancel();
            try { await session.CreateItemWithIdAsync(NamedDraft(), cancelled.Token); throw new InvalidOperationException("Expected pre-dispatch cancellation"); }
            catch (OperationCanceledException) { }
            Check(transport.Creations == 1, "Cancellation before dispatch must not send a second request");
        }
        CheckStaging();
        Console.WriteLine("PASS: server-assigned creation IDs for all eight types and both user-key sizes; shared fields; organization creation; ambiguous/malformed responses; no automatic duplicate creation; metadata-only attachment staging and changed-file rejection.");
    }

    private static VaultEditDraft NamedDraft()
    {
        var draft = VaultSession.NewDraft(2);
        return draft with { Fields = new Dictionary<string, string>(draft.Fields) { ["name"] = "Synthetic pending upload" } };
    }

    private static void CheckStaging()
    {
        var directory = Path.Combine(Path.GetTempPath(), "arcwarden-staging-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        var file = Path.Combine(directory, "synthetic-file.txt");
        var empty = Path.Combine(directory, "empty.txt");
        try
        {
            File.WriteAllText(file, "synthetic attachment content");
            File.WriteAllText(empty, "");
            var selected = StagedAttachment.FromPath(file);
            Check(selected.Name == "synthetic-file.txt" && selected.Path == Path.GetFullPath(file), "Selection must retain the original source path and filename");
            selected.Validate();
            Check(Directory.GetFiles(directory).Length == 2, "Staging must not copy file content to another local file");
            File.AppendAllText(file, " changed");
            Reject(() => selected.Validate());
            Reject(() => StagedAttachment.FromPath(empty));
            File.Delete(file);
            Reject(() => selected.Validate());
            Reject(() => StagedAttachment.FromPath(file));
        }
        finally { File.Delete(file); File.Delete(empty); Directory.Delete(directory); }
    }

    private static void Reject(Action action)
    {
        try { action(); throw new InvalidOperationException("Expected staged-file validation failure"); }
        catch (VaultInputException) { }
    }
    private static void Check(bool condition, string message) { if (!condition) throw new InvalidOperationException(message); }

    internal sealed class CreationTransport(OrganizationChecks.OrganizationServer server) : HttpMessageHandler
    {
        private readonly HttpMessageInvoker _inner = new(server, disposeHandler: false);
        public string Mode { get; init; } = "normal";
        public int Creations;
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellation)
        {
            var creation = request.Method == HttpMethod.Post && (request.RequestUri!.AbsolutePath.EndsWith("/ciphers")
                || request.RequestUri.AbsolutePath.EndsWith("/ciphers/create"));
            if (!creation) return await _inner.SendAsync(request, cancellation);
            Creations++;
            if (Mode == "reject") return new(HttpStatusCode.BadRequest);
            using var response = await _inner.SendAsync(request, cancellation);
            if (Mode == "lost-response") throw new HttpRequestException("Synthetic creation response loss");
            if (Mode == "cancelled-response") throw new OperationCanceledException("Synthetic cancelled creation response");
            if (Mode == "server-error") return new(HttpStatusCode.BadGateway);
            if (Mode == "invalid-json") return Json("invalid JSON");
            var body = server.LastWrite!.DeepClone().AsObject();
            body["id"] = Mode == "empty-id" ? Guid.Empty.ToString() : Mode == "existing-id" ? server.Editable.ToString() : server.Created.ToString();
            if (Mode == "missing-id") body.Remove("id");
            if (Mode == "wrong-type") body["type"] = 1;
            if (Mode == "wrong-key") body["key"] = "2.synthetic-wrong-key";
            return Json(body.ToJsonString());
        }
        private static HttpResponseMessage Json(string body) => new(HttpStatusCode.OK)
        { Content = new StringContent(body, Encoding.UTF8, "application/json") };
        protected override void Dispose(bool disposing) { if (disposing) _inner.Dispose(); base.Dispose(disposing); }
    }
}
