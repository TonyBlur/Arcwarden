using System.Runtime.InteropServices;
using Microsoft.UI.Xaml;
using Windows.Security.Credentials.UI;

namespace Bytewarden;

internal static class WindowsHelloUnlock
{
    public static async Task<(bool Verified, string Message)> VerifyAsync(Window window, UiText t, string? prompt = null)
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

            var hwnd = WinRT.Interop.WindowNative.GetWindowHandle(window);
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
