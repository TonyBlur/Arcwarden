namespace Arcwarden.Core;

internal enum SshAgentPrompt { Always, UntilLocked, Never }

internal sealed class SshAgentAuthorizations
{
    private readonly HashSet<(Guid Id, string Key, string Scope)> _remembered = [];

    internal bool NeedsApproval(SshAgentPrompt prompt, SshAgentIdentity identity, SshAgentContext context)
    {
        if (identity.RequiresMasterPassword || context.Scope is not { } scope) return true;
        return prompt switch
        {
            SshAgentPrompt.Never => false,
            SshAgentPrompt.UntilLocked => !_remembered.Contains((identity.Id, identity.Fingerprint, scope)),
            _ => true,
        };
    }

    internal void Remember(SshAgentPrompt prompt, SshAgentIdentity identity, SshAgentContext context)
    {
        if (prompt == SshAgentPrompt.UntilLocked && !identity.RequiresMasterPassword && context.Scope is { } scope && _remembered.Count < 1024)
            _remembered.Add((identity.Id, identity.Fingerprint, scope));
    }

    internal void Clear() => _remembered.Clear();
}
