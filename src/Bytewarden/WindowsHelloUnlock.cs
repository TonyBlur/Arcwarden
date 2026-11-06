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
                    UserConsentVerifierAvailability.NotConfiguredForUser => t.Choose("请先在 Windows 登录选项中设置 Windows Hello。", "Set up Windows Hello in Windows sign-in options."),
                    UserConsentVerifierAvailability.DisabledByPolicy => t.Choose("Windows 策略已禁用此验证方式。", "Windows policy has disabled this verification method."),
                    UserConsentVerifierAvailability.DeviceBusy => t.Choose("验证设备正忙，请稍后重试。", "The verification device is busy. Try again shortly."),
                    _ => t.Choose("此设备目前无法使用 Windows Hello。", "Windows Hello is unavailable on this device."),
                });
            }

            var hwnd = WinRT.Interop.WindowNative.GetWindowHandle(window);
            var result = await UserConsentVerifierInterop.RequestVerificationForWindowAsync(hwnd, prompt ??
                t.Choose("解锁 Bytewarden 密码库", "Unlock the Bytewarden vault"));
            return result switch
            {
                UserConsentVerificationResult.Verified => (true, t.Choose("Windows Hello 验证通过。", "Windows Hello verified your identity.")),
                UserConsentVerificationResult.Canceled => (false, t.Choose("已取消 Windows Hello 验证。", "Windows Hello verification was canceled.")),
                UserConsentVerificationResult.RetriesExhausted => (false, t.Choose("验证尝试次数已用完。", "The verification attempt limit was reached.")),
                _ => (false, t.Choose("Windows Hello 未完成验证。", "Windows Hello did not complete verification.")),
            };
        }
        catch (Exception error) when (error is COMException or UnauthorizedAccessException or InvalidOperationException)
        {
            return (false, t.Choose("Windows Hello 当前无法启动，请稍后重试。", "Windows Hello could not start. Try again shortly."));
        }
    }
}
