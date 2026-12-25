using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Arcwarden.Core;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Windows.Foundation;
using Windows.Security.Credentials;
using Windows.Security.Cryptography;
using Windows.Storage.Streams;
using WinRT;

namespace Arcwarden;

internal enum RestartHelloOutcome { Success, Canceled, Unsupported, NotEnrolled, Failed }

internal static partial class RestartHelloUnlock
{
    private const string DirectoryName = "hello";
    private const string KeyCredentialManagerClassName = "Windows.Security.Credentials.KeyCredentialManager";
    private static readonly Guid IidKeyCredentialManagerCreateWithWindowStatics =
        new("30b1b9c9-61ef-43e8-88ac-cc433b38d1a6");
    private static readonly Guid IidKeyCredentialWithWindow =
        new("050deb3b-b19c-4635-9df6-5650d66c62b1");

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetForegroundWindow(nint hWnd);

    [LibraryImport("api-ms-win-core-winrt-l1-1-0.dll")]
    private static partial int RoGetActivationFactory(nint activatableClassId, ref Guid iid, out nint factory);

    [LibraryImport("api-ms-win-core-winrt-string-l1-1-0.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int WindowsCreateString(string sourceString, int length, out nint hstring);

    [LibraryImport("api-ms-win-core-winrt-string-l1-1-0.dll")]
    private static partial int WindowsDeleteString(nint hstring);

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
            var hwnd = PrepareWindowForSystemPrompt(window, presenter, wasAlwaysOnTop);
            var credentialName = CredentialName(account);
            var createResult = await RequestCreateForWindowOrFallbackAsync(hwnd, credentialName, cancellation);
            if (createResult.Status != KeyCredentialStatus.Success || createResult.Credential is null)
                return MapStatus(createResult.Status);

            var challenge = RestartHelloKeyEnvelope.CreateChallenge();
            var challengeBuffer = CryptographicBuffer.CreateFromByteArray(challenge);
            var signResult = await RequestSignForWindowOrFallbackAsync(
                createResult.Credential, hwnd, challengeBuffer, cancellation);
            if (signResult.Status != KeyCredentialStatus.Success || signResult.Result is null)
                return MapStatus(signResult.Status);

            CryptographicBuffer.CopyToByteArray(signResult.Result, out signature);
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

            var hwnd = PrepareWindowForSystemPrompt(window, presenter, wasAlwaysOnTop);
            var openResult = await KeyCredentialManager.OpenAsync(CredentialName(account)).AsTask(cancellation);
            if (openResult.Status == KeyCredentialStatus.NotFound || openResult.Credential is null)
            {
                TryDeleteFile(path);
                return (RestartHelloOutcome.NotEnrolled, null);
            }
            if (openResult.Status != KeyCredentialStatus.Success)
                return (MapStatus(openResult.Status), null);

            var challengeBuffer = CryptographicBuffer.CreateFromByteArray(challenge);
            var signResult = await RequestSignForWindowOrFallbackAsync(
                openResult.Credential, hwnd, challengeBuffer, cancellation);
            if (signResult.Status != KeyCredentialStatus.Success || signResult.Result is null)
                return (MapStatus(signResult.Status), null);

            CryptographicBuffer.CopyToByteArray(signResult.Result, out signature);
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

    private static Task<KeyCredentialRetrievalResult> RequestCreateForWindowOrFallbackAsync(
        nint hwnd, string credentialName, CancellationToken cancellation)
    {
        if (hwnd != 0 && TryRequestCreateForWindow(hwnd, credentialName) is { } windowed)
            return windowed.AsTask(cancellation);
        return KeyCredentialManager.RequestCreateAsync(credentialName, KeyCredentialCreationOption.ReplaceExisting)
            .AsTask(cancellation);
    }

    private static Task<KeyCredentialOperationResult> RequestSignForWindowOrFallbackAsync(
        KeyCredential credential, nint hwnd, IBuffer data, CancellationToken cancellation)
    {
        if (hwnd != 0 && TryRequestSignForWindow(credential, hwnd, data) is { } windowed)
            return windowed.AsTask(cancellation);
        return credential.RequestSignAsync(data).AsTask(cancellation);
    }

    private static unsafe IAsyncOperation<KeyCredentialRetrievalResult>? TryRequestCreateForWindow(
        nint hwnd, string credentialName)
    {
        nint classId = 0;
        nint nameHString = 0;
        nint factory = 0;
        nint operation = 0;
        try
        {
            if (WindowsCreateString(KeyCredentialManagerClassName, KeyCredentialManagerClassName.Length, out classId) < 0)
                return null;
            var iid = IidKeyCredentialManagerCreateWithWindowStatics;
            if (RoGetActivationFactory(classId, ref iid, out factory) < 0 || factory == 0)
                return null;
            if (WindowsCreateString(credentialName, credentialName.Length, out nameHString) < 0)
                return null;

            var vtable = *(nint**)factory;
            var requestCreate = (delegate* unmanaged[Stdcall]<nint, ulong, nint, int, nint*, int>)vtable[6];
            var hr = requestCreate(factory, (ulong)hwnd, nameHString, (int)KeyCredentialCreationOption.ReplaceExisting, &operation);
            if (hr < 0 || operation == 0) return null;
            return MarshalInterface<IAsyncOperation<KeyCredentialRetrievalResult>>.FromAbi(operation);
        }
        finally
        {
            if (operation != 0) Marshal.Release(operation);
            if (factory != 0) Marshal.Release(factory);
            if (nameHString != 0) WindowsDeleteString(nameHString);
            if (classId != 0) WindowsDeleteString(classId);
        }
    }

    private static unsafe IAsyncOperation<KeyCredentialOperationResult>? TryRequestSignForWindow(
        KeyCredential credential, nint hwnd, IBuffer data)
    {
        nint credentialAbi = 0;
        nint withWindow = 0;
        nint bufferAbi = 0;
        nint operation = 0;
        try
        {
            credentialAbi = MarshalInspectable<KeyCredential>.FromManaged(credential);
            if (credentialAbi == 0) return null;
            var iid = IidKeyCredentialWithWindow;
            if (Marshal.QueryInterface(credentialAbi, in iid, out withWindow) < 0 || withWindow == 0)
                return null;
            bufferAbi = MarshalInterface<IBuffer>.FromManaged(data);
            if (bufferAbi == 0) return null;

            var vtable = *(nint**)withWindow;
            var requestSign = (delegate* unmanaged[Stdcall]<nint, ulong, nint, nint*, int>)vtable[6];
            var hr = requestSign(withWindow, (ulong)hwnd, bufferAbi, &operation);
            if (hr < 0 || operation == 0) return null;
            return MarshalInterface<IAsyncOperation<KeyCredentialOperationResult>>.FromAbi(operation);
        }
        finally
        {
            if (operation != 0) Marshal.Release(operation);
            if (bufferAbi != 0) Marshal.Release(bufferAbi);
            if (withWindow != 0) Marshal.Release(withWindow);
            if (credentialAbi != 0) Marshal.Release(credentialAbi);
        }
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

    private static nint PrepareWindowForSystemPrompt(Window window, OverlappedPresenter? presenter, bool wasAlwaysOnTop)
    {
        try
        {
            if (wasAlwaysOnTop && presenter is not null) presenter.IsAlwaysOnTop = false;
            var hwnd = WinRT.Interop.WindowNative.GetWindowHandle(window);
            if (hwnd != 0) SetForegroundWindow(hwnd);
            return hwnd;
        }
        catch (COMException) { return 0; }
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
