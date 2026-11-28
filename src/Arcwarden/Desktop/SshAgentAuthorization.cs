using Arcwarden.Core;

namespace Arcwarden;

internal sealed partial class VaultWindow
{
    private sealed record SshApproval(Guid Id, string Client, SshAgentIdentity Key, SshAgentContext Context, bool Remember,
        int Epoch, TaskCompletionSource<string?> Result);

    private readonly SshAgentAuthorizations _sshAuthorizations = new();
    private int _sshApprovalVersion;
    private bool _sshApprovalOpen;

    private void ClearSshAuthorizations()
    {
        _sshApprovalVersion++;
        _sshAuthorizations.Clear();
    }

    private VaultSession? ActiveSshSession() =>
        !_exitRequested && _preferences.SshAgentEnabled && _preferences.ActiveAccountId is { } id
            && _sessions.GetValueOrDefault(id) is { IsUnlocked: true } session ? session : null;

    private async Task<IReadOnlyList<SshAgentIdentity>> ListSshKeysAsync(CancellationToken cancellation)
    {
        if (ActiveSshSession() is not { } session) return [];
        var epoch = _securityEpoch;
        var revision = session.Revision;
        var keys = await Task.Run(session.ReadSshAgentIdentities, cancellation);
        return IsCurrentSshSession(session, epoch, revision) ? keys : [];
    }

    private bool IsCurrentSshSession(VaultSession session, int epoch, int revision) =>
        epoch == _securityEpoch && revision == session.Revision && ReferenceEquals(session, ActiveSshSession());

    private async Task<byte[]?> ApproveSshUseAsync(string client, SshAgentSignRequest request,
        Func<SshApproval, CancellationToken, Task<string?>> showApproval, CancellationToken cancellation)
    {
        if (ActiveSshSession() is not { } session) return null;
        var epoch = _securityEpoch;
        var revision = session.Revision;
        var version = _sshApprovalVersion;
        var prompt = _preferences.SshAgentPromptMode;
        var ownsPrompt = false;
        using var responsive = _windowEfficiency?.KeepResponsive();
        try
        {
            var identities = await Task.Run(session.ReadSshAgentIdentities, cancellation);
            var identity = identities.FirstOrDefault(entry => entry.PublicKey.AsSpan().SequenceEqual(request.PublicKey));
            if (identity is null || !IsCurrent()) return null;

            string? password = null;
            if (_sshAuthorizations.NeedsApproval(prompt, identity, request.Context))
            {
                if (_sshApprovalOpen || _browserPromptOpen) return null;
                _sshApprovalOpen = ownsPrompt = true;
                var completion = new TaskCompletionSource<string?>(TaskCreationOptions.RunContinuationsAsynchronously);
                var remember = prompt == SshAgentPrompt.UntilLocked && request.Context.Scope is not null && !identity.RequiresMasterPassword;
                var approval = new SshApproval(Guid.NewGuid(), SshAgentIdentity.DisplayName(client, 128), identity,
                    request.Context, remember, epoch, completion);
                password = await showApproval(approval, cancellation);
                if (password is null || !IsCurrent()) return null;
            }

            var signature = await Task.Run(() => session.SignWithSshKeyAsync(identity, revision, request, password, cancellation), cancellation);
            if (signature is null || !IsCurrent()) return null;
            if (ownsPrompt) _sshAuthorizations.Remember(prompt, identity, request.Context);
            return signature;
        }
        catch (Exception error) when (error is InvalidOperationException or System.Runtime.InteropServices.COMException)
        {
            return null;
        }
        finally
        {
            if (ownsPrompt) _sshApprovalOpen = false;
        }

        bool IsCurrent() => !cancellation.IsCancellationRequested && version == _sshApprovalVersion
            && IsCurrentSshSession(session, epoch, revision);
    }
}
