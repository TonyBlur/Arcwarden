using System.Buffers.Binary;
using System.Formats.Cbor;
using System.Security.Cryptography;
using System.Runtime.Versioning;
using Arcwarden;
using Arcwarden.Core;

internal static class SitePasskeyChecks
{
    private const string Site = "passkey.example.invalid";
    private const string AccountName = "synthetic website account";
    private static readonly byte[] UserId = "reference handle"u8.ToArray();

    internal static async Task RunAsync()
    {
        foreach (var modern in new[] { false, true })
        {
            using var server = new OrganizationChecks.OrganizationServer(modern: modern);
            using var transport = new VaultCreationChecks.CreationTransport(server);
            using var http = new HttpClient(transport);
            using var session = server.Open(http);
            var challenge = SHA256.HashData("synthetic WebAuthn challenge"u8);

            var verified = false;
            var created = await Register(session, approve: _ =>
            {
                verified = true;
                return Task.FromResult(true);
            }) ?? throw new InvalidOperationException("Passkey should register.");
            Check(verified && transport.Creations == 1 && server.Created == created.ItemId,
                "Verification precedes one encrypted write to the bound account.");
            var payload = server.LastWrite!.ToJsonString();
            Check(!payload.Contains(AccountName, StringComparison.Ordinal) && !payload.Contains(Site, StringComparison.Ordinal)
                && (server.LastWrite["data"] is not null) == modern, "Both account formats must encrypt private key material and metadata.");
            var match = session.ReadSitePasskeys(Site.ToUpperInvariant(), Array.Empty<byte[]>()).Single();
            Check(match.ItemId == created.ItemId && match.CredentialId.AsSpan().SequenceEqual(created.CredentialId)
                && match.UserHandle.AsSpan().SequenceEqual(UserId) && match.UserName == AccountName, "Expected metadata after authenticated sync.");

            var target = session.ReadSitePasskeyTargets(Site, AccountName).Single();
            Check(target.ItemId == created.ItemId && target.HasPasskey && session.CanCreateSitePasskey
                && session.ReadSitePasskeyTargets("unrelated.example.invalid", AccountName).Count == 0
                && session.ReadSitePasskeyTargets(Site, "different user").Count == 0,
                "The registration picker must only offer an editable login for the same site and username.");

            using var key = ReadAttestation(created);
            var signed = await session.AssertSitePasskeyAsync(created.ItemId, Site, created.CredentialId,
                new[] { created.CredentialId }, challenge, Verified, default);
            Check(signed is not null && signed.CredentialId.AsSpan().SequenceEqual(created.CredentialId)
                && signed.UserHandle.AsSpan().SequenceEqual(UserId) && signed.AuthenticatorData.Length == 37
                && signed.AuthenticatorData.AsSpan(0, 32).SequenceEqual(SHA256.HashData("passkey.example.invalid"u8))
                && signed.AuthenticatorData[32] == 0x1d && BinaryPrimitives.ReadUInt32BigEndian(signed.AuthenticatorData.AsSpan(33)) == 0
                && key.VerifyData(signed.AuthenticatorData.Concat(challenge).ToArray(), signed.Signature, HashAlgorithmName.SHA256,
                    DSASignatureFormat.Rfc3279DerSequence), "The relying party must be able to verify the exact RP and challenge.");

            CheckCtapResponse(created, signed!);

            async Task<bool> UnexpectedVerification(CancellationToken cancellation)
            {
                await Task.Yield();
                throw new InvalidOperationException("An invalid request must be refused before requesting verification.");
            }

            Check(await session.AssertSitePasskeyAsync(created.ItemId, "unrelated.example.invalid", created.CredentialId, [],
                    challenge, UnexpectedVerification, default) is null
                && await session.AssertSitePasskeyAsync(created.ItemId, Site, created.CredentialId, [RandomNumberGenerator.GetBytes(16)],
                    challenge, UnexpectedVerification, default) is null
                && await session.AssertSitePasskeyAsync(created.ItemId, Site, created.CredentialId, [],
                    new byte[31], UnexpectedVerification, default) is null
                && await session.AssertSitePasskeyAsync(created.ItemId, Site, created.CredentialId, [],
                    challenge, _ => Task.FromResult(false), default) is null, "RP, credential and user-verification gates must all apply.");

            var writes = server.Writes;
            await Reject(() => Register(session, existing: created.ItemId));
            await Reject(() => Register(session, excluded: new[] { created.CredentialId }));
            await Reject(() => Register(session, site: "https://passkey.example.invalid/path"));
            Check(await Register(session, approve: _ => Task.FromResult(false)) is null && server.Writes == writes,
                "Invalid, excluded or unapproved creation must not write.");
            var replacement = await Register(session, existing: created.ItemId, replace: true);
            Check(replacement is { ItemId: var id } && id == created.ItemId
                && !replacement.CredentialId.AsSpan().SequenceEqual(created.CredentialId)
                && session.ReadSitePasskeys(Site, [created.CredentialId]).Count == 0
                && session.ReadSitePasskeys(Site, [replacement.CredentialId]).Count == 1,
                "Explicit replacement must retain the item ID and stop using the old credential.");
            var replacementId = replacement!.CredentialId;
            Check(await session.AssertSitePasskeyAsync(created.ItemId, Site, replacementId, [], challenge, _ =>
            {
                session.DeactivateView();
                session.ActivateView();
                return Task.FromResult(true);
            }, default) is null, "A result must not follow verification from a previous active account view.");
            await WindowsPasskeyDiscoveryChecks.RunAsync(session, replacement!, Site, AccountName, UserId);
            session.Lock();
            Check(session.SitePasskeyVersion is null && !session.CanCreateSitePasskey && session.ReadSitePasskeyTargets(Site, AccountName).Count == 0
                && session.ReadSitePasskeys(Site, []).Count == 0
                && await session.AssertSitePasskeyAsync(created.ItemId, Site, replacementId, [], challenge,
                    UnexpectedVerification, default) is null, "A locked site passkey must not sign.");
        }

        using (var server = new OrganizationChecks.OrganizationServer())
        using (var transport = new VaultCreationChecks.CreationTransport(server))
        using (var http = new HttpClient(transport))
        using (var session = server.Open(http))
        {
            var writes = server.Writes;
            await Reject(() => Register(session, approve: _ =>
            {
                session.Lock();
                return Task.FromResult(true);
            }));
            Check(server.Writes == writes, "Locking during verification must prevent a private key write.");
        }

        await SitePasskeyCounterChecks.RunAsync();

        if (OperatingSystem.IsWindows())
        {
            WindowsPasskeyComChecks.Run();
            CheckWindowsProofFormats();
            CheckWindowsRequestDecoding();
        }
        Console.WriteLine("PASS: website passkey registration and RP-verified ES256 signatures through encrypted legacy and V2 vaults; replacement, RP scope, exclusion, verification, locking and account switching.");
    }

    [SupportedOSPlatform("windows")]
    private static void CheckWindowsProofFormats()
    {
        var request = "synthetic Windows passkey operation"u8.ToArray();
        var modified = request.ToArray();
        modified[^1] ^= 1;
        using var ec = new ECDsaCng(256);
        var ecPublic = ec.Key.Export(CngKeyBlobFormat.GenericPublicBlob);
        var ecSignature = ec.SignData(request, HashAlgorithmName.SHA256);
        using var rsa = new RSACng(2048);
        var rsaPublic = rsa.Key.Export(CngKeyBlobFormat.GenericPublicBlob);
        var rsaSignature = rsa.SignData(request, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        Check(WindowsPasskeyRequest.VerifySignature(ecPublic, request, ecSignature)
            && WindowsPasskeyRequest.VerifySignature(rsaPublic, request, rsaSignature)
            && !WindowsPasskeyRequest.VerifySignature(ecPublic, modified, ecSignature)
            && !WindowsPasskeyRequest.VerifySignature(rsaPublic, modified, rsaSignature)
            && !WindowsPasskeyRequest.VerifySignature(ecPublic, request, rsaSignature)
            && !WindowsPasskeyRequest.VerifySignature(new byte[8], request, ecSignature),
            "Windows proof verification must support CNG ECDSA and RSA-PSS and reject altered requests and keys.");
        Check(WindowsPasskeyRequest.Authenticate(Guid.NewGuid(), Guid.NewGuid(), request, ecSignature) is null,
            "A signature from an unregistered provider must not open an operation.");
    }

    [SupportedOSPlatform("windows")]
    private static void CheckWindowsRequestDecoding()
    {
        if (!WindowsPasskeyRequest.IsSupported)
        {
            Console.WriteLine("SKIP: this Windows installation does not expose the passkey-provider request decoders.");
            return;
        }
        var hash = SHA256.HashData("synthetic platform challenge"u8);
        var id = Guid.NewGuid().ToByteArray(bigEndian: true);
        var create = new CborWriter(CborConformanceMode.Ctap2Canonical);
        create.WriteStartMap(5);
        create.WriteInt32(1); create.WriteByteString(hash);
        create.WriteInt32(2); create.WriteStartMap(2);
        create.WriteTextString("id"); create.WriteTextString(Site);
        create.WriteTextString("name"); create.WriteTextString("Synthetic site");
        create.WriteEndMap();
        create.WriteInt32(3); create.WriteStartMap(3);
        create.WriteTextString("id"); create.WriteByteString(UserId);
        create.WriteTextString("name"); create.WriteTextString(AccountName);
        create.WriteTextString("displayName"); create.WriteTextString("Synthetic user");
        create.WriteEndMap();
        create.WriteInt32(4); create.WriteStartArray(1); create.WriteStartMap(2);
        create.WriteTextString("alg"); create.WriteInt32(-7);
        create.WriteTextString("type"); create.WriteTextString("public-key");
        create.WriteEndMap(); create.WriteEndArray();
        create.WriteInt32(5); WriteDescriptor(create, id);
        create.WriteEndMap();

        var decoded = WindowsPasskeyRequest.TryDecodeMakeCredential(create.Encode(), out var creation, out var failure);
        Check(decoded && creation is not null && creation.RelyingParty == Site && creation.RelyingPartyName == "Synthetic site"
            && creation.UserName == AccountName && creation.DisplayName == "Synthetic user"
            && creation.UserHandle.AsSpan().SequenceEqual(UserId) && creation.ExcludedCredentials.Single().AsSpan().SequenceEqual(id),
            $"The native Windows makeCredential decoder must return the signed request fields and exclusion list ({failure ?? "field-mismatch"}).");

        var get = new CborWriter(CborConformanceMode.Ctap2Canonical);
        get.WriteStartMap(3);
        get.WriteInt32(1); get.WriteTextString(Site);
        get.WriteInt32(2); get.WriteByteString(hash);
        get.WriteInt32(3); WriteDescriptor(get, id);
        get.WriteEndMap();
        var assertion = WindowsPasskeyRequest.DecodeGetAssertion(get.Encode());
        Check(assertion is not null && assertion.RelyingParty == Site && assertion.ClientDataHash.AsSpan().SequenceEqual(hash)
            && assertion.AllowedCredentials.Single().AsSpan().SequenceEqual(id)
            && WindowsPasskeyRequest.DecodeGetAssertion(new byte[] { 0xff }) is null,
            "The native Windows getAssertion decoder must return the exact challenge and credential list and reject malformed bytes.");
        Console.WriteLine("PASS: installed Windows WebAuthn decodes makeCredential and getAssertion requests with matching RP, user and credential lists.");

        static void WriteDescriptor(CborWriter writer, byte[] credential)
        {
            writer.WriteStartArray(1); writer.WriteStartMap(2);
            writer.WriteTextString("id"); writer.WriteByteString(credential);
            writer.WriteTextString("type"); writer.WriteTextString("public-key");
            writer.WriteEndMap(); writer.WriteEndArray();
        }
    }

    private static Task<SitePasskeyRegistrationResult?> Register(VaultSession session, string site = Site,
        Guid? existing = null, bool replace = false, byte[][]? excluded = null, Func<CancellationToken, Task<bool>>? approve = null) =>
        session.RegisterSitePasskeyAsync(site, "Synthetic passkey website", UserId, AccountName, "Synthetic user",
            excluded ?? [], existing, replace, approve ?? Verified, default);

    private static Task<bool> Verified(CancellationToken cancellation) => Task.FromResult(true);

    internal static ECDsa ReadAttestation(SitePasskeyRegistrationResult created, string relyingParty = Site)
    {
        var attestation = new CborReader(created.AttestationObject, CborConformanceMode.Ctap2Canonical);
        Check(attestation.ReadStartMap() == 3 && attestation.ReadTextString() == "fmt"
            && attestation.ReadTextString() == "none" && attestation.ReadTextString() == "attStmt"
            && attestation.ReadStartMap() == 0, "Expected a standard none attestation.");
        attestation.ReadEndMap();
        Check(attestation.ReadTextString() == "authData", "Expected authenticator data.");
        var bytes = attestation.ReadByteString();
        attestation.ReadEndMap();
        Check(attestation.BytesRemaining == 0
            && bytes.AsSpan(0, 32).SequenceEqual(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(relyingParty)))
            && bytes[32] == 0x5d && bytes.AsSpan(33, 20).IndexOfAnyExcept((byte)0) == -1
            && BinaryPrimitives.ReadUInt16BigEndian(bytes.AsSpan(53, 2)) == 16
            && bytes.AsSpan(55, 16).SequenceEqual(created.CredentialId), "Validate RP hash, flags, no AAGUID and credential ID.");
        var cose = new CborReader(bytes.AsMemory(71), CborConformanceMode.Ctap2Canonical);
        Check(cose.ReadStartMap() == 5 && cose.ReadInt32() == 1 && cose.ReadInt32() == 2
            && cose.ReadInt32() == 3 && cose.ReadInt32() == -7 && cose.ReadInt32() == -1
            && cose.ReadInt32() == 1 && cose.ReadInt32() == -2, "Expected a COSE EC2 ES256 key on P-256.");
        var x = cose.ReadByteString();
        Check(cose.ReadInt32() == -3, "Expected second key coordinate.");
        var y = cose.ReadByteString();
        cose.ReadEndMap();
        Check(cose.BytesRemaining == 0 && x.Length == 32 && y.Length == 32, "Expected complete P-256 coordinates.");
        return ECDsa.Create(new ECParameters { Curve = ECCurve.NamedCurves.nistP256, Q = new ECPoint { X = x, Y = y } });
    }

    private static async Task Reject(Func<Task> action)
    {
        try { await action(); }
        catch (VaultInputException) { return; }
        throw new InvalidOperationException("Expected site passkey preflight to reject the request.");
    }

    private static void CheckCtapResponse(SitePasskeyRegistrationResult registration, SitePasskeyAssertionResult assertion)
    {
        var attestation = new CborReader(registration.AttestationObject, CborConformanceMode.Ctap2Canonical);
        _ = attestation.ReadStartMap();
        _ = attestation.ReadTextString();
        _ = attestation.ReadTextString();
        _ = attestation.ReadTextString();
        attestation.SkipValue();
        _ = attestation.ReadTextString();
        var data = attestation.ReadByteString();

        var created = new CborReader(WindowsPasskeyResponse.MakeCredential(registration), CborConformanceMode.Ctap2Canonical);
        Check(created.ReadStartMap() == 3 && created.ReadInt32() == 1 && created.ReadTextString() == "none"
            && created.ReadInt32() == 2 && created.ReadByteString().AsSpan().SequenceEqual(data)
            && created.ReadInt32() == 3 && created.ReadStartMap() == 0, "CTAP registration must retain the exact authenticator data.");
        created.ReadEndMap();
        created.ReadEndMap();

        var signed = new CborReader(WindowsPasskeyResponse.GetAssertion(assertion), CborConformanceMode.Ctap2Canonical);
        Check(signed.ReadStartMap() == 5 && signed.ReadInt32() == 1 && signed.ReadStartMap() == 2
            && signed.ReadTextString() == "id" && signed.ReadByteString().AsSpan().SequenceEqual(assertion.CredentialId)
            && signed.ReadTextString() == "type" && signed.ReadTextString() == "public-key", "CTAP assertion must name the selected credential.");
        signed.ReadEndMap();
        Check(signed.ReadInt32() == 2 && signed.ReadByteString().AsSpan().SequenceEqual(assertion.AuthenticatorData)
            && signed.ReadInt32() == 3 && signed.ReadByteString().AsSpan().SequenceEqual(assertion.Signature)
            && signed.ReadInt32() == 4 && signed.ReadStartMap() == 1 && signed.ReadTextString() == "id"
            && signed.ReadByteString().AsSpan().SequenceEqual(assertion.UserHandle), "CTAP assertion must preserve the proof and the user handle.");
        signed.ReadEndMap();
        Check(signed.ReadInt32() == 5 && signed.ReadInt32() == 1, "Exactly one credential was selected.");
        signed.ReadEndMap();
    }

    private static void Check(bool result, string message)
    {
        if (!result) throw new InvalidOperationException(message);
    }
}
