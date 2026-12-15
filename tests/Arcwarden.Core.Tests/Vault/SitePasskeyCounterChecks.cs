using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using Arcwarden.Core;

internal static class SitePasskeyCounterChecks
{
    internal static async Task RunAsync()
    {
        const string rp = "counter.example.invalid";
        var handle = "synthetic account id"u8.ToArray();
        var hash = SHA256.HashData("counted credential challenge"u8);

        foreach (var modern in new[] { false, true })
        {
            using var server = new OrganizationChecks.OrganizationServer(modern: modern);
            using var transport = new CounterTransport(server);
            using var http = new HttpClient(transport);
            using var vault = server.Open(http);
            var registration = await vault.RegisterSitePasskeyAsync(rp, "Counted fixture", handle, "fixture user", "",
                [], null, false, Approved, default) ?? throw new InvalidOperationException("Fixture registration failed.");
            var itemId = registration.ItemId;
            var credentialId = registration.CredentialId;
            var ciphertext = server.Cipher(itemId);

            Seed(18);
            await vault.SyncAsync(default);
            Check(vault.ReadSitePasskeys(rp, []).Single().ItemId == itemId
                && vault.ReadSitePasskeyMetadata(vault.SitePasskeyVersion!.Value, default).Count == 1,
                "An editable counted passkey should be discoverable.");

            using var publicKey = SitePasskeyChecks.ReadAttestation(registration, rp);
            var fullSyncs = 0;
            server.BeforeSync = _ => { fullSyncs++; return Task.CompletedTask; };
            foreach (var expected in new uint[] { 19, 20 })
            {
                server.DenyDetails = expected == 20;
                var result = await Assert(Approved);
                Check(result is not null && Counter(result) == expected && ReadCount() == expected
                    && publicKey.VerifyData(result.AuthenticatorData.Concat(hash).ToArray(), result.Signature,
                        HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence),
                    "The assertion must include the signed, server-confirmed counter.");
            }
            Check(server.DetailsReads == 4 && fullSyncs == 2,
                "A supported details endpoint handles both checks without a full sync; an unavailable endpoint falls back.");
            server.DenyDetails = false;
            Check(vault.ReadItems().Items.Single(item => item.Id == itemId).Name == "Counted fixture"
                && vault.ReadSitePasskeys(rp, []).Single().UserName == "fixture user", "The counter update must preserve the login.");

            transport.Mode = CounterTransport.WriteMode.Ignore;
            Check(await Assert(Approved) is null && ReadCount() == 20, "An acknowledged write without read-back cannot release a signature.");
            transport.Mode = CounterTransport.WriteMode.Normal;
            transport.AfterWrite = () => Seed(21);
            Check(await Assert(Approved) is null && ReadCount() == 21, "A different encrypted write with the same count cannot confirm the operation.");
            transport.AfterWrite = null;
            transport.Mode = CounterTransport.WriteMode.Reject;
            Check(await Assert(Approved) is null && ReadCount() == 21, "A revision conflict cannot release a signature.");
            transport.Mode = CounterTransport.WriteMode.Normal;

            var writes = transport.Updates;
            Check(await Assert(_ =>
            {
                Seed(22);
                return Task.FromResult(true);
            }) is null && transport.Updates == writes && ReadCount() == 22,
                "A server-side change after the user chose the credential must be refreshed before any write.");

            var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var confirmations = 0;
            async Task<bool> Simultaneous(CancellationToken token)
            {
                if (Interlocked.Increment(ref confirmations) == 2) ready.TrySetResult();
                await release.Task.WaitAsync(token);
                return true;
            }
            var one = Assert(Simultaneous);
            var two = Assert(Simultaneous);
            try { await ready.Task.WaitAsync(TimeSpan.FromSeconds(5)); }
            finally { release.TrySetResult(); }
            var completed = await Task.WhenAll(one, two);
            Check(completed.Count(result => result is not null) == 1 && Counter(completed.Single(result => result is not null)!) == 23
                && ReadCount() == 23 && transport.Updates == writes + 1, "Simultaneous operations may issue a counter value only once.");

            transport.AfterWrite = () => transport.Disconnected = true;
            var beforeDisconnect = transport.Updates;
            Check(await Assert(Approved) is null && vault.IsOffline && ReadCount() == 24
                && transport.Updates == beforeDisconnect + 1,
                "Losing the connection after the server saved a counter must withhold the signature and never replay the write.");
            Check(vault.ReadSitePasskeys(rp, []).Count == 0
                && vault.ReadSitePasskeyMetadata(vault.SitePasskeyVersion!.Value, default).Count == 0
                && await Assert(_ => throw new InvalidOperationException("Offline counters cannot prompt.")) is null,
                "Offline counted credentials are absent from both the picker and Windows suggestions.");
            transport.Disconnected = false;
            transport.AfterWrite = null;
            await vault.SyncAsync(default);
            var resumed = await Assert(Approved);
            Check(resumed is not null && Counter(resumed) == 25 && ReadCount() == 25
                && transport.Updates == beforeDisconnect + 2,
                "After reconnecting, the next assertion must advance past the unconfirmed server write.");

            Seed(uint.MaxValue);
            await vault.SyncAsync(default);
            Check(await Assert(_ => throw new InvalidOperationException("Overflow cannot prompt for user verification.")) is null
                && vault.ReadSitePasskeys(rp, []).Count == 0, "The counter cannot wrap to zero.");
            Seed(26);
            await vault.SyncAsync(default);
            transport.AfterWrite = vault.Lock;
            Check(await Assert(Approved) is null && ReadCount() == 27, "Lock after saving must prevent delivery of the assertion.");

            Task<SitePasskeyAssertionResult?> Assert(Func<CancellationToken, Task<bool>> approve) =>
                vault.AssertSitePasskeyAsync(itemId, rp, credentialId, [], hash, approve, default);

            void Seed(uint count)
            {
                var itemKey = BitwardenCrypto.UnwrapSymmetricKey(ciphertext["key"]!.GetValue<string>(), server.UserKey);
                try
                {
                    if (modern)
                    {
                        using var blob = BitwardenCipherBlob.Open(ciphertext["data"]!.GetValue<string>(), itemKey, "login");
                        var clear = blob.CloneContent();
                        clear["typeData"]!["fido2Credentials"]![0]!["counter"] = (long)count;
                        ciphertext["data"] = BitwardenCipherBlob.Seal(clear, itemKey);
                    }
                    else ciphertext["login"]!["fido2Credentials"]![0]!["counter"] =
                        BitwardenCrypto.EncryptMessage(Encoding.UTF8.GetBytes(count.ToString(CultureInfo.InvariantCulture)), itemKey);
                    ciphertext["revisionDate"] = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture);
                }
                finally { CryptographicOperations.ZeroMemory(itemKey); }
            }

            uint ReadCount()
            {
                var itemKey = BitwardenCrypto.UnwrapSymmetricKey(ciphertext["key"]!.GetValue<string>(), server.UserKey);
                try
                {
                    if (modern)
                    {
                        using var blob = BitwardenCipherBlob.Open(ciphertext["data"]!.GetValue<string>(), itemKey, "login");
                        var clear = blob.CloneContent();
                        return checked((uint)clear["typeData"]!["fido2Credentials"]![0]!["counter"]!.GetValue<long>());
                    }
                    return uint.Parse(BitwardenCrypto.DecryptText(ciphertext["login"]!["fido2Credentials"]![0]!["counter"]!.ToString(), itemKey)!,
                        CultureInfo.InvariantCulture);
                }
                finally { CryptographicOperations.ZeroMemory(itemKey); }
            }
        }
        Console.WriteLine("PASS: legacy and V2 counted passkeys with encrypted read-back, stale or concurrent writes, server acknowledgement without saving, offline recovery, overflow, and lock.");
    }

    private static uint Counter(SitePasskeyAssertionResult value) => BinaryPrimitives.ReadUInt32BigEndian(value.AuthenticatorData.AsSpan(33));

    private static Task<bool> Approved(CancellationToken _) => Task.FromResult(true);

    private static void Check(bool valid, string message)
    {
        if (!valid) throw new InvalidOperationException(message);
    }

    private sealed class CounterTransport(OrganizationChecks.OrganizationServer server) : HttpMessageHandler
    {
        internal enum WriteMode { Normal, Ignore, Reject }

        private readonly HttpMessageInvoker _inner = new(new VaultCreationChecks.CreationTransport(server));
        internal WriteMode Mode;
        internal bool Disconnected;
        internal Action? AfterWrite;
        internal int Updates;

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellation)
        {
            if (Disconnected) throw new HttpRequestException("Simulated loss of connectivity.");
            if (request.Method != HttpMethod.Put || request.RequestUri?.AbsolutePath.StartsWith("/api/ciphers/", StringComparison.Ordinal) != true)
                return await _inner.SendAsync(request, cancellation);
            Updates++;
            if (Mode == WriteMode.Ignore) return new(HttpStatusCode.OK);
            if (Mode == WriteMode.Reject) return new(HttpStatusCode.Conflict);
            var response = await _inner.SendAsync(request, cancellation);
            if (response.IsSuccessStatusCode && Guid.TryParse(request.RequestUri!.Segments[^1], out var itemId))
            {
                var item = server.Cipher(itemId);
                var prior = DateTimeOffset.Parse(item["revisionDate"]!.ToString(), CultureInfo.InvariantCulture);
                item["revisionDate"] = prior.AddMilliseconds(1).ToString("O", CultureInfo.InvariantCulture);
            }
            AfterWrite?.Invoke();
            return response;
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) _inner.Dispose();
            base.Dispose(disposing);
        }
    }
}
