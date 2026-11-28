using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Arcwarden.Core;

internal static partial class V2SignInChecks
{
    private static async Task VerifyGeneratorPoliciesAsync(VaultSession session, V2Server server, BitwardenClient client, string password)
    {
        var cancellation = CancellationToken.None;
        var orgA = Guid.NewGuid();
        var orgB = Guid.NewGuid();
        var ignoredOrg = Guid.NewGuid();
        server.OrganizationFixtures.Add(new JsonObject { ["id"] = orgA, ["enabled"] = true, ["status"] = 2, ["type"] = 0 });
        server.OrganizationFixtures.Add(new JsonObject { ["id"] = orgB, ["enabled"] = true, ["status"] = 1, ["type"] = 1 });
        server.OrganizationFixtures.Add(new JsonObject { ["id"] = ignoredOrg, ["enabled"] = true, ["status"] = 0, ["type"] = 2 });
        var first = new JsonObject
        {
            ["organizationId"] = orgA, ["type"] = 2, ["enabled"] = true, ["data"] = new JsonObject
            {
                ["overridePasswordType"] = "passphrase", ["minNumberWords"] = 8,
                ["minLength"] = 30, ["useUpper"] = true, ["minNumbers"] = 5, ["capitalize"] = true,
            },
        };
        var second = new JsonObject
        {
            ["organizationId"] = orgB, ["type"] = 2, ["enabled"] = true, ["data"] = new JsonObject
            {
                ["overridePasswordType"] = "password", ["minLength"] = 34, ["minNumberWords"] = 9,
                ["useLowercase"] = true, ["numberCount"] = 2, ["minSpecial"] = 4, ["includeNumber"] = true,
            },
        };
        var ignored = new JsonObject
        {
            ["organizationId"] = ignoredOrg, ["type"] = 2, ["enabled"] = true, ["data"] = new JsonObject { ["minLength"] = 120 },
        };
        server.PolicyFixtures.Add(first);
        server.PolicyFixtures.Add(second);
        server.PolicyFixtures.Add(ignored);
        try
        {
            await session.SyncAsync(cancellation);
            var policy = session.GeneratorPolicy;
            var preferred = new GeneratorOptions
            {
                StandaloneTab = 1, PasswordLength = 14, Uppercase = false, Lowercase = false,
                Digits = false, Symbols = false, MinimumDigits = 0, MinimumSymbols = 0, WordCount = 4,
            };
            var effective = policy.Apply(preferred);
            Assert(policy is { RequiredMode: 0, MinimumLength: 34, MinimumDigits: 5, MinimumSymbols: 4, MinimumWords: 9 }
                && policy.ModeFor(preferred.StandaloneTab) == 0 && policy.ModeFor(2) == 2
                && effective is { Uppercase: true, Lowercase: true, Digits: true, Symbols: true, PasswordLength: 34 },
                "Policies apply to owner and accepted administrator, merge requirements, and leave the username mode available");
            for (var sample = 0; sample < 100; sample++)
            {
                var generated = CredentialGenerator.Password(effective);
                Assert(generated.Length == 34 && generated.Any(char.IsAsciiLetterUpper) && generated.Any(char.IsAsciiLetterLower)
                    && generated.Count(char.IsAsciiDigit) >= 5 && generated.Count(character => !char.IsAsciiLetterOrDigit(character)) >= 4
                    && !generated.Any(character => "Il1O0o|".Contains(character)),
                    "Every generated result satisfies the effective minimums and the ambiguity preference");
            }
            Assert(preferred is { PasswordLength: 14, WordCount: 4, Digits: false, Symbols: false },
                "The organization constraints do not overwrite the saved user preferences");

            server.PolicyFixtures.Remove(second);
            first["data"]!["includeNumber"] = true;
            await session.SyncAsync(cancellation);
            var phrasePolicy = session.GeneratorPolicy;
            var phraseOptions = phrasePolicy.Apply(preferred);
            Assert(phrasePolicy.ModeFor(0) == 1 && phrasePolicy.ModeFor(2) == 2,
                "Removing the password mandate activates the passphrase mode");
            var words = Enumerable.Repeat("azure", 7776).ToArray();
            var phrase = CredentialGenerator.Passphrase(words, phraseOptions, "-");
            Assert(phrase.Split('-').Length == 8 && phrase.Count(char.IsAsciiDigit) == 1
                && phrase.Split('-').All(word => word.StartsWith("Azure", StringComparison.Ordinal)), "The passphrase uses the required word count, case and number");

            using var buffer = new MemoryStream();
            await session.EncodeCache().WriteAsync(buffer, cancellation);
            var image = buffer.ToArray();
            try
            {
                using var restored = await VaultSession.DecodeCacheAsync(client, session.CacheAccount, password, image, cancellation);
                Assert(restored?.GeneratorPolicy == phrasePolicy, "Offline generation reapplies the cached organization policy");
            }
            finally { CryptographicOperations.ZeroMemory(image); }

            first["data"]!["minNumberWords"] = 21;
            await session.SyncAsync(cancellation);
            var unsupported = session.GeneratorPolicy;
            Assert(!unsupported.SupportsMode(1) && unsupported.SupportsMode(2), "Unsupported passphrase requirements never weaken policy and do not block usernames");
            try
            {
                CredentialGenerator.Passphrase(words, unsupported.Apply(preferred), "-");
                throw new InvalidOperationException("An unsupported passphrase could be generated");
            }
            catch (VaultInputException) { }
        }
        finally
        {
            server.PolicyFixtures.Remove(first);
            server.PolicyFixtures.Remove(second);
            server.PolicyFixtures.Remove(ignored);
            server.OrganizationFixtures.Clear();
            await session.SyncAsync(cancellation);
        }
        Assert(session.GeneratorPolicy == default, "Removing organization policies restores the configured defaults");
        Console.WriteLine("PASS: generator organization roles, merged modes and minima, password samples, passphrases, offline restore and policy refresh.");
    }
}
