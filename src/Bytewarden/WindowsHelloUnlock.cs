using System.Runtime.InteropServices;
using Microsoft.UI.Xaml;
using Windows.Security.Credentials.UI;

namespace Bytewarden;

internal static partial class WindowsHelloUnlock
{
    public static Task<(bool Verified, string Message)> VerifyAsync(Window window, UiText t, string? prompt = null) =>
        VerifyAsync(() => WinRT.Interop.WindowNative.GetWindowHandle(window), t, prompt, CancellationToken.None);

    public static Task<(bool Verified, string Message)> VerifyForegroundAsync(
        UiText t, string prompt, CancellationToken cancellation) =>
        VerifyAsync(GetForegroundWindow, t, prompt, cancellation);

    [LibraryImport("user32.dll")]
    private static partial nint GetForegroundWindow();

    private static async Task<(bool Verified, string Message)> VerifyAsync(
        Func<nint> getOwner, UiText t, string? prompt, CancellationToken cancellation)
    {
        try
        {
            var availability = await UserConsentVerifier.CheckAvailabilityAsync();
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

            if (cancellation.IsCancellationRequested) return (false, t.Get("WindowsHello.VerificationCanceled"));
            // Resolve the foreground owner at the time of the consent request.
            var hwnd = getOwner();
            if (hwnd == 0) return (false, t.Get("WindowsHello.LaunchFailed"));
            var result = await UserConsentVerifierInterop.RequestVerificationForWindowAsync(hwnd, prompt ??
                t.Get("WindowsHello.UnlockTheBytewardenVault"));
            return result switch
            {
                UserConsentVerificationResult.Verified => (true, t.Get("WindowsHello.WindowsHelloVerifiedYourIdentity")),
                UserConsentVerificationResult.Canceled => (false, t.Get("WindowsHello.VerificationCanceled")),
                UserConsentVerificationResult.RetriesExhausted => (false, t.Get("WindowsHello.AttemptLimitReached")),
                _ => (false, t.Get("WindowsHello.VerificationIncomplete")),
            };
        }
        catch (Exception error) when (error is COMException or UnauthorizedAccessException or InvalidOperationException)
        {
            return (false, t.Get("WindowsHello.LaunchFailed"));
        }
    }
}
