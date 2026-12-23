using System.Runtime.InteropServices;
using System.Runtime.InteropServices.WindowsRuntime;
using System.Security.Cryptography;
using Arcwarden.Core;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Windows.Security.Credentials;
using Windows.Security.Cryptography;

namespace Arcwarden;

internal enum RestartHelloOutcome { Success, Canceled, Unsupported, NotEnrolled, Failed }

internal static partial class RestartHelloUnlock
{
    private const string DirectoryName = "hello";

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetForegroundWindow(nint hWnd);

    public static bool HasKey(string appDataDirectory, AccountProfile account)
    {
        if (string.IsNullOrWhiteSpace(appDataDirectory) || account is null || !account.IsValid()) return false;
        try { return File.Exists(FilePath(appDataDirectory, account)); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException) { return false; }
    }

    public static async Task<RestartHelloOutcome> EnrollAsync(
        string appDataDirectory, Window window, AccountProfile account, byte[] vaultKey, CancellationToken cancellation)
    {
        if (!AppStorage.IsPackaged) return RestartHelloOutcome.Unsupported;
        if (!await IsSupportedAsync(cancellation)) return RestartHelloOutcome.Unsupported;

        var presenter = GetOverlappedPresenter(window);
        var wasAlwaysOnTop = presenter?.IsAlwaysOnTop == true;
        byte[]? signature = null;
        byte[]? envelope = null;
        byte[]? protectedBlob = null;
        try
        {
            PrepareWindowForSystemPrompt(window, presenter, wasAlwaysOnTop);
            var credentialName = CredentialName(account);
            var createResult = await KeyCredentialManager.RequestCreateAsync(
                credentialName, KeyCredentialCreationOption.ReplaceExisting).AsTask(cancellation);
            if (createResult.Status != KeyCredentialStatus.Success || createResult.Credential is null)
                return MapStatus(createResult.Status);

            var challenge = RestartHelloKeyEnvelope.CreateChallenge();
            var signResult = await createResult.Credential.RequestSignAsync(
                CryptographicBuffer.CreateFromByteArray(challenge)).AsTask(cancellation);
            if (signResult.Status != KeyCredentialStatus.Success || signResult.Result is null)
                return MapStatus(signResult.Status);

            signature = signResult.Result.ToArray();
            envelope = RestartHelloKeyEnvelope.Seal(account, vaultKey, challenge, signature);
            protectedBlob = RestartHelloKeyEnvelope.ProtectForCurrentUser(account, envelope);
            WriteAtomically(FilePath(appDataDirectory, account), protectedBlob);
            return RestartHelloOutcome.Success;
        }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested)
        {
            return RestartHelloOutcome.Canceled;
        }
        catch (Exception error) when (error is COMException or CryptographicException or IOException
            or UnauthorizedAccessException or InvalidOperationException)
        {
            return RestartHelloOutcome.Failed;
        }
        finally
        {
            RestoreWindowAlwaysOnTop(presenter, wasAlwaysOnTop);
            if (signature is not null) CryptographicOperations.ZeroMemory(signature);
            if (envelope is not null) CryptographicOperations.ZeroMemory(envelope);
            if (protectedBlob is not null) CryptographicOperations.ZeroMemory(protectedBlob);
        }
    }

    public static async Task<(RestartHelloOutcome Outcome, byte[]? VaultKey)> UnlockAsync(
        string appDataDirectory, Window window, AccountProfile account, CancellationToken cancellation)
    {
        if (!AppStorage.IsPackaged) return (RestartHelloOutcome.Unsupported, null);
        var path = FilePath(appDataDirectory, account);
        if (!File.Exists(path)) return (RestartHelloOutcome.NotEnrolled, null);

        var presenter = GetOverlappedPresenter(window);
        var wasAlwaysOnTop = presenter?.IsAlwaysOnTop == true;
        byte[]? protectedBlob = null;
        byte[]? envelope = null;
        byte[]? signature = null;
        try
        {
            protectedBlob = await File.ReadAllBytesAsync(path, cancellation);
            envelope = RestartHelloKeyEnvelope.UnprotectForCurrentUser(account, protectedBlob);
            if (!RestartHelloKeyEnvelope.TryExtractChallenge(envelope, out var challenge))
            {
                TryDeleteFile(path);
                return (RestartHelloOutcome.NotEnrolled, null);
            }

            if (!await IsSupportedAsync(cancellation)) return (RestartHelloOutcome.Unsupported, null);

            PrepareWindowForSystemPrompt(window, presenter, wasAlwaysOnTop);
            var openResult = await KeyCredentialManager.OpenAsync(CredentialName(account)).AsTask(cancellation);
            if (openResult.Status == KeyCredentialStatus.NotFound || openResult.Credential is null)
            {
                TryDeleteFile(path);
                return (RestartHelloOutcome.NotEnrolled, null);
            }
            if (openResult.Status != KeyCredentialStatus.Success)
                return (MapStatus(openResult.Status), null);

            var signResult = await openResult.Credential.RequestSignAsync(
                CryptographicBuffer.CreateFromByteArray(challenge)).AsTask(cancellation);
            if (signResult.Status != KeyCredentialStatus.Success || signResult.Result is null)
                return (MapStatus(signResult.Status), null);

            signature = signResult.Result.ToArray();
            var vaultKey = RestartHelloKeyEnvelope.Open(account, envelope, signature);
            if (vaultKey is null) return (RestartHelloOutcome.Failed, null);
            return (RestartHelloOutcome.Success, vaultKey);
        }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested)
        {
            return (RestartHelloOutcome.Canceled, null);
        }
        catch (Exception error) when (error is COMException or CryptographicException or IOException
            or UnauthorizedAccessException or InvalidOperationException)
        {
            return (RestartHelloOutcome.Failed, null);
        }
        finally
        {
            RestoreWindowAlwaysOnTop(presenter, wasAlwaysOnTop);
            if (signature is not null) CryptographicOperations.ZeroMemory(signature);
            if (envelope is not null) CryptographicOperations.ZeroMemory(envelope);
            if (protectedBlob is not null) CryptographicOperations.ZeroMemory(protectedBlob);
        }
    }

    public static async Task ClearAsync(string appDataDirectory, AccountProfile account)
    {
        TryDeleteFile(FilePath(appDataDirectory, account));
        if (!AppStorage.IsPackaged) return;
        try { await KeyCredentialManager.DeleteAsync(CredentialName(account)); }
        catch (Exception error) when (error is COMException or UnauthorizedAccessException or InvalidOperationException) { }
    }

    private static async Task<bool> IsSupportedAsync(CancellationToken cancellation)
    {
        try { return await KeyCredentialManager.IsSupportedAsync().AsTask(cancellation); }
        catch (Exception error) when (error is COMException or UnauthorizedAccessException or InvalidOperationException) { return false; }
    }

    private static OverlappedPresenter? GetOverlappedPresenter(Window window)
    {
        try { return window.AppWindow?.Presenter as OverlappedPresenter; }
        catch (COMException) { return null; }
    }

    private static void PrepareWindowForSystemPrompt(Window window, OverlappedPresenter? presenter, bool wasAlwaysOnTop)
    {
        try
        {
            if (wasAlwaysOnTop && presenter is not null) presenter.IsAlwaysOnTop = false;
            var hwnd = WinRT.Interop.WindowNative.GetWindowHandle(window);
            if (hwnd != 0) SetForegroundWindow(hwnd);
        }
        catch (COMException) { }
    }

    private static void RestoreWindowAlwaysOnTop(OverlappedPresenter? presenter, bool wasAlwaysOnTop)
    {
        if (!wasAlwaysOnTop || presenter is null) return;
        try { presenter.IsAlwaysOnTop = true; }
        catch (COMException) { }
    }

    private static RestartHelloOutcome MapStatus(KeyCredentialStatus status) => status switch
    {
        KeyCredentialStatus.UserCanceled => RestartHelloOutcome.Canceled,
        KeyCredentialStatus.NotFound => RestartHelloOutcome.NotEnrolled,
        KeyCredentialStatus.UserPrefersPassword => RestartHelloOutcome.Canceled,
        KeyCredentialStatus.SecurityDeviceLocked => RestartHelloOutcome.Failed,
        _ => RestartHelloOutcome.Failed,
    };

    private static string CredentialName(AccountProfile account) =>
        $"Arcwarden.RestartHello.{VaultCacheStore.Binding(account)[..24]}";

    private static string FilePath(string appDataDirectory, AccountProfile account) =>
        Path.Combine(appDataDirectory, DirectoryName, $"{VaultCacheStore.Binding(account)}.hello");

    private static void WriteAtomically(string path, byte[] bytes)
    {
        var directory = Path.GetDirectoryName(path)!;
        Directory.CreateDirectory(directory);
        var temporary = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            File.WriteAllBytes(temporary, bytes);
            File.Move(temporary, path, overwrite: true);
        }
        finally
        {
            TryDeleteFile(temporary);
        }
    }

    private static void TryDeleteFile(string path)
    {
        try { if (File.Exists(path)) File.Delete(path); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException) { }
    }
}
