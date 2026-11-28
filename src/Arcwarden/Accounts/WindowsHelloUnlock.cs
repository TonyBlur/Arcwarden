using System.Runtime.InteropServices;
using Microsoft.UI.Xaml;
using Windows.Security.Credentials.UI;

namespace Arcwarden;

internal static partial class WindowsHelloUnlock
{
    public static Task<(bool Verified, string Message)> VerifyAsync(Window window, UiText t, string? prompt = null) =>
        VerifyAsync(WinRT.Interop.WindowNative.GetWindowHandle(window), t, prompt, CancellationToken.None);

    internal static async Task<(bool Verified, string Message)> VerifyAsync(
        nint owner, UiText t, string? prompt, CancellationToken cancellation)
    {
        try
        {
            if (owner == 0) return (false, t.Get("WindowsHello.LaunchFailed"));
            var availability = await UserConsentVerifier.CheckAvailabilityAsync().AsTask(cancellation);
            if (availability != UserConsentVerifierAvailability.Available)
            {
                return (false, availability switch
                {
                    UserConsentVerifierAvailability.NotConfiguredForUser => t.Get("WindowsHello.SetupRequired"),
                    UserConsentVerifierAvailability.DisabledByPolicy => t.Get("WindowsHello.DisabledByPolicy"),
                    UserConsentVerifierAvailability.DeviceBusy => t.Get("WindowsHello.DeviceBusy"),
                    _ => t.Get("WindowsHello.DeviceUnavailable"),
                });
            }

            cancellation.ThrowIfCancellationRequested();
            var result = await UserConsentVerifierInterop.RequestVerificationForWindowAsync(owner, prompt ??
                t.Get("WindowsHello.UnlockTheArcwardenVault")).AsTask(cancellation);
            cancellation.ThrowIfCancellationRequested();
            return result switch
            {
                UserConsentVerificationResult.Verified => (true, t.Get("WindowsHello.WindowsHelloVerifiedYourIdentity")),
                UserConsentVerificationResult.Canceled => (false, t.Get("WindowsHello.VerificationCanceled")),
                UserConsentVerificationResult.RetriesExhausted => (false, t.Get("WindowsHello.AttemptLimitReached")),
                _ => (false, t.Get("WindowsHello.VerificationIncomplete")),
            };
        }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested)
        {
            return (false, t.Get("WindowsHello.VerificationCanceled"));
        }
        catch (Exception error) when (error is COMException or UnauthorizedAccessException or InvalidOperationException)
        {
            return (false, t.Get("WindowsHello.LaunchFailed"));
        }
    }
}
