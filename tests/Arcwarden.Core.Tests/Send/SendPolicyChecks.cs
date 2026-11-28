using System.Text.Json.Nodes;
using Arcwarden.Core;

internal static partial class V2SignInChecks
{
    private static async Task VerifySendPoliciesAsync(VaultSession session, V2Server server, Guid itemId)
    {
        var cancellation = CancellationToken.None;
        var sends = server.Sends;
        var text = new SendDraft("Policy fixture Send", "Synthetic text", null, TimeSpan.FromHours(24), "",
            null, false, false, Recipients: "recipient@example.invalid");
        var passwordSend = await session.CreateSendAsync(text with { Recipients = null, Password = "synthetic" }, cancellation);
        var disabled = new JsonObject { ["type"] = 6, ["enabled"] = true };
        server.PolicyFixtures.Add(disabled);
        await session.SyncAsync(cancellation);
        var passwordDraft = await session.ReadSendDraftAsync(passwordSend.Id, cancellation);
        var before = sends.LastWrite;
        await ExpectSendPolicy(() => session.CreateSendAsync(text, cancellation));
        await ExpectSendPolicy(() => session.UpdateSendAsync(passwordDraft, cancellation));
        await ExpectSendPolicy(() => session.RemoveSendPasswordAsync(passwordSend.Id, cancellation));
        Assert(!session.GetSendRestrictions().CanWrite && (await session.ListSendsAsync(cancellation)).Any(item => item.Id == passwordSend.Id)
            && (await session.ReadSendDraftAsync(passwordSend.Id, cancellation)).Audience == SendAudience.Password
            && ReferenceEquals(before, sends.LastWrite), "Disable Send keeps the owner view and blocks all write variants");

        var controls = new JsonObject
        {
            ["type"] = 21, ["enabled"] = true, ["data"] = new JsonObject
            {
                ["allowedSendTypes"] = new JsonArray(JsonValue.Create(0), JsonValue.Create(2)),
                ["whoCanAccess"] = 2, ["allowedDomains"] = "Example.Invalid, second.invalid", ["deletionHours"] = 24,
            },
        };
        server.PolicyFixtures.Remove(disabled);
        server.PolicyFixtures.Add(controls);
        server.PolicyFixtures.Add(new JsonObject
        {
            ["type"] = 7, ["enabled"] = true, ["data"] = new JsonObject { ["disableHideEmail"] = true },
        });
        await session.SyncAsync(cancellation);
        var limits = session.GetSendRestrictions();
        Assert(limits is { CanWrite: true, CanHideEmail: false, RequiredAudience: SendAudience.Email, DeletionHours: 24 }
            && limits.AllowsType(0) && !limits.AllowsType(1) && limits.AllowsType(2), "Both generations of Send policies apply");
        await ExpectSendPolicy(() => session.CreateSendAsync(text with { Recipients = null }, cancellation));
        await ExpectSendPolicy(() => session.CreateSendAsync(text with { HideEmail = true }, cancellation));
        await ExpectSendPolicy(() => session.CreateSendAsync(text with { Lifetime = TimeSpan.FromDays(2) }, cancellation));
        await ExpectSendPolicy(() => session.CreateSendAsync(text with { FilePath = "unused.fixture" }, cancellation));
        await ExpectSendPolicy(() => session.CreateSendAsync(text with { Recipients = "person@sub.example.invalid" }, cancellation));
        await ExpectSendPolicy(() => session.RemoveSendPasswordAsync(passwordSend.Id, cancellation));
        Assert(ReferenceEquals(before, sends.LastWrite), "Rejected text, file and password-removal requests never reach the server");

        var compliant = await session.CreateSendAsync(text with { Recipients = "recipient@example.invalid; second@SECOND.INVALID" }, cancellation);
        var draft = await session.ReadSendDraftAsync(compliant.Id, cancellation);
        sends.Records[compliant.Id]["creationDate"] = draft.DeletesAt.AddHours(-24);
        await session.UpdateSendAsync(draft with { PrivateNote = "Policy allows this edit" }, cancellation);
        draft = await session.ReadSendDraftAsync(compliant.Id, cancellation);
        await ExpectSendPolicy(() => session.UpdateSendAsync(draft with { DeletesAt = draft.DeletesAt.AddMinutes(10) }, cancellation));
        await ExpectSendPolicy(() => session.UpdateSendAsync(draft,
            new SendAccessUpdate(SendAudience.Email, "recipient@outside.invalid"), cancellation));

        server.SendPremium = true;
        await session.SyncAsync(cancellation);
        var item = session.ReadItems().Items.Single(value => value.Id == itemId);
        await ExpectSendPolicy(() => session.ShareItemAsync(itemId, item.Modified, "person@outside.invalid",
            TimeSpan.FromHours(24), false, cancellation));
        var link = await session.ShareItemAsync(itemId, item.Modified, "person@example.invalid", TimeSpan.FromDays(2), false, cancellation);
        Assert(link.Entry.DeletesAt <= DateTimeOffset.UtcNow.AddHours(24).AddSeconds(1),
            "Shared vault items use the same recipient domains and organization lifetime");
        await session.DeleteSendAsync(link.Entry.Id, cancellation);

        // Start a sync while the current snapshot permits writing. The pending create must honor its replacement.
        var (syncEntered, resumeSync) = server.PauseNextSync();
        var syncing = session.SyncAsync(cancellation);
        await syncEntered.WaitAsync(TimeSpan.FromSeconds(5), cancellation);
        var queued = session.CreateSendAsync(text, cancellation);
        before = sends.LastWrite;
        server.PolicyFixtures.Add(disabled);
        resumeSync();
        await syncing;
        await ExpectSendPolicy(() => queued);
        Assert(ReferenceEquals(before, sends.LastWrite), "The queued Send rechecks policy after a sync replaces the snapshot");
        await session.DeleteSendAsync(compliant.Id, cancellation);
        await session.DeleteSendAsync(passwordSend.Id, cancellation);
        server.PolicyFixtures.Clear();
        await session.SyncAsync(cancellation);
        Console.WriteLine("PASS: Send organization disable, type, authentication, domain, email visibility and deletion controls.");
    }

    private static async Task ExpectSendPolicy(Func<Task> operation)
    {
        try { await operation(); }
        catch (SendPolicyException) { return; }
        throw new InvalidOperationException("The Send write ignored an organization policy");
    }
}
