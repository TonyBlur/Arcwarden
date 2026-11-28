using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Arcwarden.Core;

internal static partial class V2SignInChecks
{
    private static async Task VerifySessionPoliciesAsync(VaultSession session, V2Server server, BitwardenClient client, string password)
    {
        var cancellation = CancellationToken.None;
        var orgId = Guid.NewGuid();
        var organization = new JsonObject { ["id"] = orgId, ["enabled"] = true, ["status"] = 2, ["usePolicies"] = true, ["type"] = 0 };
        var configuration = new JsonObject { ["type"] = "custom", ["minutes"] = 7, ["action"] = "logOut" };
        var timeout = new JsonObject { ["organizationId"] = orgId, ["type"] = 9, ["enabled"] = true, ["data"] = configuration };
        var pin = new JsonObject { ["organizationId"] = orgId, ["type"] = 14, ["enabled"] = true };
        server.OrganizationFixtures.Add(organization);
        server.PolicyFixtures.Add(timeout);
        server.PolicyFixtures.Add(pin);
        try
        {
            await session.SyncAsync(cancellation);
            Assert(session.SecurityPolicy is { Timeout.Limit: null, BlocksNewPin: true, AllowsConfiguredPin: true },
                "The owner is exempt from session timeout but an existing login can only retain its previously configured PIN");

            organization["type"] = 1;
            await session.SyncAsync(cancellation);
            var policy = session.SecurityPolicy.Timeout;
            Assert(policy is { Limit: 7, RequiredAction: TimeoutAction.SignOut, CustomMaximum: 7 }
                && policy.AllowsOption(5) && !policy.AllowsOption(15)
                && !policy.AllowsOption(SessionTimeoutSettings.WhenAppRestarts)
                && !policy.AllowsOption(SessionTimeoutSettings.Never),
                "An administrator is subject to the timeout, can choose a shorter duration, and cannot choose an unbounded timeout");
            Assert(policy.Apply(new SessionTimeoutSettings(5)).SignsOut
                && policy.Apply(new SessionTimeoutSettings(15)) is { Option: SessionTimeoutSettings.CustomTimeout, CustomMinutes: 7, SignsOut: true }
                && policy.Apply(new SessionTimeoutSettings(SessionTimeoutSettings.CustomTimeout, 3)).CustomMinutes == 3
                && policy.Apply(new SessionTimeoutSettings(SessionTimeoutSettings.CustomTimeout, 12)).CustomMinutes == 7,
                "The effective timeout applies the exact ceiling and policy action");

            using var buffer = new MemoryStream();
            await session.EncodeCache().WriteAsync(buffer, cancellation);
            var image = buffer.ToArray();
            try
            {
                using var offline = await VaultSession.DecodeCacheAsync(client, session.CacheAccount, password, image, cancellation);
                Assert(offline?.SecurityPolicy == session.SecurityPolicy,
                    "An authenticated offline cache preserves policy and the current login's existing-PIN eligibility");
            }
            finally { CryptographicOperations.ZeroMemory(image); }

            using var fresh = await client.SignInAsync(session.CacheAccount, password, Guid.NewGuid(), null, cancellation);
            Assert(fresh.SecurityPolicy is { BlocksNewPin: true, PreservesExistingPin: false, AllowsConfiguredPin: false },
                "Signing in again revokes an existing PIN under the policy");

            organization["status"] = 0;
            await fresh.SyncAsync(cancellation);
            Assert(fresh.SecurityPolicy == default, "An invited user is exempt from the session policies");
            organization["status"] = 1;
            await fresh.SyncAsync(cancellation);
            Assert(fresh.SecurityPolicy is { BlocksNewPin: true, PreservesExistingPin: true },
                "An accepted organization policy applies for an existing login");
            organization["enabled"] = false;
            await fresh.SyncAsync(cancellation);
            Assert(fresh.SecurityPolicy == default, "Disablement removes both policy restrictions");
            organization["enabled"] = true;
            organization["providerId"] = Guid.NewGuid();
            await fresh.SyncAsync(cancellation);
            Assert(fresh.SecurityPolicy == default, "Provider users follow the SDK exemption");
        }
        finally
        {
            server.PolicyFixtures.Remove(pin);
            server.PolicyFixtures.Remove(timeout);
            server.OrganizationFixtures.Remove(organization);
            await session.SyncAsync(cancellation);
        }

        SessionTimeoutPolicy Parse(string source) => SessionTimeoutPolicy.FromPolicy(JsonSerializer.Deserialize<JsonElement>(source));
        var immediate = Parse("""{"type":"immediately","action":"lock"}""");
        Assert(immediate.Apply(new SessionTimeoutSettings()).Option == 1
            && SessionTimeoutSettings.Options.Where(immediate.AllowsOption).SequenceEqual(new[] { 1 }),
            "Windows promotes immediate timeout to one minute and shows only that supported choice");
        var locked = Parse("""{"type":"onSystemLock"}""");
        Assert(locked.Apply(new SessionTimeoutSettings(SessionTimeoutSettings.WhenSystemSleeps)).Option == SessionTimeoutSettings.WhenSystemLocks
            && locked.Apply(new SessionTimeoutSettings(5)).Option == 5,
            "The lock event replaces incompatible event choices, while timed choices remain available");
        var restart = Parse("""{"type":"onAppRestart"}""");
        Assert(restart.Apply(new SessionTimeoutSettings(SessionTimeoutSettings.Never)).Option == SessionTimeoutSettings.WhenAppRestarts,
            "An app restart limit excludes Never");
        Assert(Parse("""{"minutes":3,"action":"lock"}""").Apply(new SessionTimeoutSettings(5, Action: TimeoutAction.SignOut))
            is { Option: SessionTimeoutSettings.CustomTimeout, CustomMinutes: 3, Action: TimeoutAction.Lock },
            "The legacy timeout data shape applies without a type field");
        Assert(Parse("""{"type":"never","action":"logOut"}""").Apply(new SessionTimeoutSettings(5))
            is { Option: 5, Action: TimeoutAction.SignOut }, "Never does not set a timeout ceiling");
        Console.WriteLine("PASS: managed session timeout and PIN policies, role exemptions, online updates, cache restore, and fresh login.");
    }
}
