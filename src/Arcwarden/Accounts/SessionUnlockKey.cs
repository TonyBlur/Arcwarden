using System.Security.Cryptography;
using Arcwarden.Core;
using Microsoft.UI.Xaml;

namespace Arcwarden;

internal sealed class SessionUnlockKey : IDisposable
{
    private readonly ProcessProtectedKey _protectedKey;

    private SessionUnlockKey(ProcessProtectedKey protectedKey) => _protectedKey = protectedKey;

    public static SessionUnlockKey? Protect(byte[] vaultKey) =>
        ProcessProtectedKey.Seal(vaultKey) is { } key ? new SessionUnlockKey(key) : null;

    public Task<byte[]?> OpenWithHelloAsync(Window window, UiText text) =>
        OpenAfterVerificationAsync(WindowsHelloUnlock.VerifyAsync(window, text));

    internal Task<byte[]?> OpenWithBrowserHelloAsync(nint owner, UiText text, string prompt, CancellationToken cancellation) =>
        OpenAfterVerificationAsync(WindowsHelloUnlock.VerifyAsync(owner, text, prompt, cancellation));

    private async Task<byte[]?> OpenAfterVerificationAsync(Task<(bool Verified, string Message)> verification)
    {
        var result = await verification;
        return result.Verified ? _protectedKey.Open() : null;
    }

    public async Task<byte[]?> OpenWithPinAsync(string verifier, string pin)
    {
        if (!await PinUnlock.MatchesAsync(verifier, pin)) return null;
        return _protectedKey.Open() ?? throw new CryptographicException("The protected session key is unavailable.");
    }

    public void Dispose() => _protectedKey.Dispose();
}
