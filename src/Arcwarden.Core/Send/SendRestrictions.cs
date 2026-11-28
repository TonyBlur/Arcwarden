using System.Text.Json;

namespace Arcwarden.Core;

public sealed class SendPolicyException : Exception;

public readonly record struct SendRestrictions(bool CanWrite, bool CanHideEmail, int TypeMask,
    SendAudience? RequiredAudience, string? RecipientDomains, int? DeletionHours)
{
    public bool AllowsType(int type) => CanWrite && type is >= 0 and <= 2 && (TypeMask & (1 << type)) != 0
        && (type != 2 || AllowsAudience(SendAudience.Email));

    public bool AllowsAudience(SendAudience audience) => RequiredAudience is null || RequiredAudience == audience;

    internal void CheckRecipients(string? recipients)
    {
        if (RequiredAudience != SendAudience.Email || RecipientDomains is null) return;
        var domains = RecipientDomains.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
        if (domains.Length == 0) return;
        if (recipients is null || recipients.Split(',').Any(address =>
                !domains.Contains(address[(address.LastIndexOf('@') + 1)..], StringComparer.OrdinalIgnoreCase)))
            throw new SendPolicyException();
    }
}

public sealed partial class VaultSession
{
    private const int DisableSendPolicy = 6;
    private const int SendOptionsPolicy = 7;
    private const int SendControlsPolicy = 21;

    public SendRestrictions GetSendRestrictions() => GetSendRestrictions(allowOffline: false);

    internal SendRestrictions GetSendRestrictions(bool allowOffline)
    {
        lock (_state) return ReadSendRestrictions(allowOffline);
    }

    // The server combines disable flags and takes the first configured value for each remaining control.
    // Called under _state to use a single synchronized policy snapshot.
    private SendRestrictions ReadSendRestrictions(bool allowOffline = false)
    {
        if (_key is null || _offline && !allowOffline) return default;
        var canWrite = true;
        var canHideEmail = true;
        int? typeMask = null;
        int? whoCanAccess = null;
        int? deletionHours = null;
        string? domains = null;

        foreach (var policy in _snapshot.Body.Array("policies"))
        {
            var type = policy.Number("type");
            if (type is not (DisableSendPolicy or SendOptionsPolicy or SendControlsPolicy) || !PolicyApplies(policy))
                continue;

            var data = policy.Object("data");
            if (type == DisableSendPolicy || type == SendControlsPolicy && data.Field("disableSend").ValueKind == JsonValueKind.True)
                canWrite = false;
            if (type is SendOptionsPolicy or SendControlsPolicy && data.Field("disableHideEmail").ValueKind == JsonValueKind.True)
                canHideEmail = false;
            if (type != SendControlsPolicy) continue;

            if (typeMask is null && data.Field("allowedSendTypes") is { ValueKind: JsonValueKind.Array } allowed)
            {
                var mask = 0;
                foreach (var value in allowed.EnumerateArray())
                    if (value.ValueKind == JsonValueKind.Number && value.TryGetInt32(out var kind) && kind is >= 0 and <= 2)
                        mask |= 1 << kind;
                typeMask = mask;
            }
            if (whoCanAccess is null && data.Field("whoCanAccess") is { ValueKind: JsonValueKind.Number } access
                && access.TryGetInt32(out var mode))
                whoCanAccess = mode;
            if (deletionHours is null && data.Number("deletionHours") is > 0 and <= 744 and var hours)
                deletionHours = hours;
            domains ??= data.Text("allowedDomains");
        }

        var audience = whoCanAccess switch { 1 => SendAudience.Password, 2 => SendAudience.Email, _ => (SendAudience?)null };
        return new(canWrite, canHideEmail, typeMask ?? 0b111, audience,
            audience == SendAudience.Email ? domains : null, deletionHours);
    }

    private readonly record struct SendWrite(int Type, SendAudience Audience, string? Recipients, bool HideEmail,
        DateTimeOffset? Deletion, DateTimeOffset? Creation = null, bool Existing = false);

    private void CheckSendWrite(long epoch, SendWrite write)
    {
        lock (_state)
        {
            EnsureSendAccess(epoch);
            var restrictions = ReadSendRestrictions();
            if (!restrictions.AllowsType(write.Type) || !restrictions.AllowsAudience(write.Audience)
                || write.HideEmail && !restrictions.CanHideEmail)
                throw new SendPolicyException();
            restrictions.CheckRecipients(write.Recipients);
            if (restrictions.DeletionHours is not { } hours) return;

            var creation = write.Existing ? write.Creation : DateTimeOffset.UtcNow;
            if (creation is null || write.Deletion is null)
                throw new BitwardenException(BitwardenProblem.InvalidServerResponse);

            // Match the server's clock-skew allowance and measure from the original creation time for edits.
            if (write.Deletion.Value - creation.Value > TimeSpan.FromHours(hours) + TimeSpan.FromMinutes(1))
                throw new SendPolicyException();
        }
    }
}
