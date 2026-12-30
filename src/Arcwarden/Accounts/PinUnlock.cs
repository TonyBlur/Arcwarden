using System.Security.Cryptography;
using System.Text;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Windows.Security.Cryptography;
using Windows.Security.Cryptography.DataProtection;

namespace Arcwarden;

internal static class PinUnlock
{
    private const int SaltSize = 16;
    private const int HashSize = 32;
    private const int Iterations = 600_000;
    public const int MaxAttempts = 5;

    public static async Task<string> CreateVerifierAsync(string pin)
    {
        if (!ValidPin(pin)) throw new ArgumentException(nameof(pin));
        var proof = new byte[SaltSize + HashSize];
        RandomNumberGenerator.Fill(proof.AsSpan(0, SaltSize));
        try
        {
            await Task.Run(() => Derive(pin, proof.AsSpan(0, SaltSize), proof.AsSpan(SaltSize)));
            var encrypted = await new DataProtectionProvider("LOCAL=user").ProtectAsync(CryptographicBuffer.CreateFromByteArray(proof));
            return CryptographicBuffer.EncodeToBase64String(encrypted);
        }
        finally { CryptographicOperations.ZeroMemory(proof); }
    }

    public static async Task<bool> MatchesAsync(string verifier, string pin)
    {
        if (!ValidPin(pin) || verifier.Length > 4096) return false;
        var proof = await new DataProtectionProvider().UnprotectAsync(CryptographicBuffer.DecodeFromBase64String(verifier));
        CryptographicBuffer.CopyToByteArray(proof, out var bytes);
        var hash = new byte[HashSize];
        try
        {
            if (bytes.Length != SaltSize + HashSize) return false;
            await Task.Run(() => Derive(pin, bytes.AsSpan(0, SaltSize), hash));
            return CryptographicOperations.FixedTimeEquals(bytes.AsSpan(SaltSize), hash);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
            CryptographicOperations.ZeroMemory(hash);
        }
    }

    public static async Task<string?> PromptAsync(Window window, UiText t, bool enroll, Action activity)
    {
        if (window.Content is not FrameworkElement root || root.XamlRoot is null) return null;
        var pin = new PasswordBox { Header = t.Get("Pin.PIN"), MaxLength = 12 };
        var confirm = new PasswordBox { Header = t.Get("Pin.ConfirmPIN"), MaxLength = 12 };
        var panel = new StackPanel { Spacing = 10 };
        if (enroll) panel.Children.Add(new TextBlock
        {
            Text = t.Get("Pin.EnrollmentHint"),
            TextWrapping = TextWrapping.Wrap,
        });
        panel.Children.Add(pin);
        if (enroll) panel.Children.Add(confirm);
        var dialog = new ContentDialog
        {
            XamlRoot = root.XamlRoot,
            RequestedTheme = root.RequestedTheme,
            PrimaryButtonText = enroll ? t.Get("Pin.SavePIN") : t.Get("Common.Unlock"),
            DefaultButton = ContentDialogButton.Primary,
            IsPrimaryButtonEnabled = false,
        };
        DialogChrome.SetContent(dialog, t, t.Get(enroll ? "Pin.SetAnUnlockPIN" : "Accounts.UnlockWithPIN"), panel);
        dialog.Opened += (_, _) => pin.Focus(FocusState.Programmatic);

        void Validate(object sender, RoutedEventArgs args)
        {
            activity();
            dialog.IsPrimaryButtonEnabled = ValidPin(pin.Password) && (!enroll || pin.Password == confirm.Password);
        }
        pin.PasswordChanged += Validate;
        confirm.PasswordChanged += Validate;
        try
        {
#pragma warning disable REACTOR_DIALOG_001 // PIN input is handled by the native dialog and discarded on close.
            return await dialog.ShowAsync() == ContentDialogResult.Primary ? pin.Password : null;
#pragma warning restore REACTOR_DIALOG_001
        }
        catch (Exception error) when (error is InvalidOperationException or System.Runtime.InteropServices.COMException)
        {
            return null;
        }
        finally
        {
            pin.PasswordChanged -= Validate;
            confirm.PasswordChanged -= Validate;
            pin.Password = "";
            confirm.Password = "";
        }
    }

    private static bool ValidPin(string pin) => pin.Length is >= 6 and <= 12 && pin.All(char.IsAsciiDigit);

    private static void Derive(string pin, ReadOnlySpan<byte> salt, Span<byte> output)
    {
        Span<byte> digits = stackalloc byte[12];
        var count = Encoding.UTF8.GetBytes(pin, digits);
        try { Rfc2898DeriveBytes.Pbkdf2(digits[..count], salt, output, Iterations, HashAlgorithmName.SHA256); }
        finally { CryptographicOperations.ZeroMemory(digits); }
    }
}
