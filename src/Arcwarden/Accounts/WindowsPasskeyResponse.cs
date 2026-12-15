using System.Formats.Cbor;
using Arcwarden.Core;

namespace Arcwarden;

internal static class WindowsPasskeyResponse
{
    internal static byte[] MakeCredential(SitePasskeyRegistrationResult registration)
    {
        var reader = new CborReader(registration.AttestationObject, CborConformanceMode.Ctap2Canonical);
        if (reader.ReadStartMap() != 3 || reader.ReadTextString() != "fmt" || reader.ReadTextString() != "none"
            || reader.ReadTextString() != "attStmt" || reader.ReadStartMap() != 0)
            throw new InvalidDataException("Expected a passkey without identifying attestation.");
        reader.ReadEndMap();
        if (reader.ReadTextString() != "authData") throw new InvalidDataException("Missing passkey authenticator data.");
        var data = reader.ReadByteString();
        reader.ReadEndMap();

        // The native callback returns CTAP CBOR, with numeric keys instead of WebAuthn attestation keys.
        var writer = new CborWriter(CborConformanceMode.Ctap2Canonical);
        writer.WriteStartMap(3);
        writer.WriteInt32(1);
        writer.WriteTextString("none");
        writer.WriteInt32(2);
        writer.WriteByteString(data);
        writer.WriteInt32(3);
        writer.WriteStartMap(0);
        writer.WriteEndMap();
        writer.WriteEndMap();
        return writer.Encode();
    }

    internal static byte[] GetAssertion(SitePasskeyAssertionResult assertion)
    {
        var writer = new CborWriter(CborConformanceMode.Ctap2Canonical);
        writer.WriteStartMap(5);
        writer.WriteInt32(1);
        writer.WriteStartMap(2);
        writer.WriteTextString("id");
        writer.WriteByteString(assertion.CredentialId);
        writer.WriteTextString("type");
        writer.WriteTextString("public-key");
        writer.WriteEndMap();
        writer.WriteInt32(2);
        writer.WriteByteString(assertion.AuthenticatorData);
        writer.WriteInt32(3);
        writer.WriteByteString(assertion.Signature);
        writer.WriteInt32(4);
        writer.WriteStartMap(1);
        writer.WriteTextString("id");
        writer.WriteByteString(assertion.UserHandle);
        writer.WriteEndMap();
        writer.WriteInt32(5);
        writer.WriteInt32(1);
        writer.WriteEndMap();
        return writer.Encode();
    }
}
