using Bytewarden.Core;
using Microsoft.UI.Xaml;

namespace Bytewarden;

internal sealed class SessionUnlockKey : IDisposable
{
    private readonly ProcessProtectedKey _protectedKey;

    private SessionUnlockKey(ProcessProtectedKey protectedKey) => _protectedKey = protectedKey;

    public static SessionUnlockKey? Protect(byte[] vaultKey) =>
        ProcessProtectedKey.Seal(vaultKey) is { } key ? new SessionUnlockKey(key) : null;

    public async Task<byte[]?> OpenWithHelloAsync(Window window, UiText text, string? prompt = null)
    {
        var result = await WindowsHelloUnlock.VerifyAsync(window, text, prompt);
        return result.Verified ? _protectedKey.Open() : null;
    }

    public async Task<byte[]?> OpenWithPinAsync(string verifier, string pin) =>
        await PinUnlock.MatchesAsync(verifier, pin) ? _protectedKey.Open() : null;

    public void Dispose() => _protectedKey.Dispose();
}
