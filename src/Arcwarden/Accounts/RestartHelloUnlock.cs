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
    private static readonly Guid IidAsyncInfo =
        new("00000036-0000-0000-c000-000000000046");
    private static readonly Guid IidBuffer =
        new("905a0fe0-bc53-11df-8c49-001e4fc686da");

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
        catch (OperationCanceledException)
        {
            return RestartHelloOutcome.Canceled;
        }
        catch (Exception error) when (error is COMException or CryptographicException or IOException
            or UnauthorizedAccessException or InvalidOperationException or NotSupportedException)
        {
            CrashGuard.Record(error, "RestartHelloUnlock.EnrollAsync");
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
        catch (OperationCanceledException)
        {
            return (RestartHelloOutcome.Canceled, null);
        }
        catch (Exception error) when (error is COMException or CryptographicException or IOException
            or UnauthorizedAccessException or InvalidOperationException or NotSupportedException)
        {
            CrashGuard.Record(error, "RestartHelloUnlock.UnlockAsync");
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

    private static async Task<KeyCredentialRetrievalResult> RequestCreateForWindowOrFallbackAsync(
        nint hwnd, string credentialName, CancellationToken cancellation)
    {
        if (hwnd != 0 && TryStartCreateForWindow(hwnd, credentialName) is var operation && operation != 0)
        {
            if (await AwaitRawOperationAsync(operation, KeyCredentialRetrievalResult.FromAbi, cancellation) is { } result)
                return result;
        }
        return await KeyCredentialManager.RequestCreateAsync(credentialName, KeyCredentialCreationOption.ReplaceExisting)
            .AsTask(cancellation);
    }

    private static async Task<KeyCredentialOperationResult> RequestSignForWindowOrFallbackAsync(
        KeyCredential credential, nint hwnd, IBuffer data, CancellationToken cancellation)
    {
        if (hwnd != 0 && TryStartSignForWindow(credential, hwnd, data) is var operation && operation != 0)
        {
            if (await AwaitRawOperationAsync(operation, KeyCredentialOperationResult.FromAbi, cancellation) is { } result)
                return result;
        }
        return await credential.RequestSignAsync(data).AsTask(cancellation);
    }

    private static unsafe nint TryStartCreateForWindow(nint hwnd, string credentialName)
    {
        nint classId = 0;
        nint nameHString = 0;
        nint factory = 0;
        nint operation = 0;
        try
        {
            if (WindowsCreateString(KeyCredentialManagerClassName, KeyCredentialManagerClassName.Length, out classId) < 0)
                return 0;
            var iid = IidKeyCredentialManagerCreateWithWindowStatics;
            if (RoGetActivationFactory(classId, ref iid, out factory) < 0 || factory == 0)
                return 0;
            if (WindowsCreateString(credentialName, credentialName.Length, out nameHString) < 0)
                return 0;

            var vtable = *(nint**)factory;
            var requestCreate = (delegate* unmanaged[Stdcall]<nint, ulong, nint, int, nint*, int>)vtable[6];
            var hr = requestCreate(factory, (ulong)hwnd, nameHString, (int)KeyCredentialCreationOption.ReplaceExisting, &operation);
            return hr >= 0 ? operation : 0;
        }
        finally
        {
            if (factory != 0) Marshal.Release(factory);
            if (nameHString != 0) WindowsDeleteString(nameHString);
            if (classId != 0) WindowsDeleteString(classId);
        }
    }

    private static unsafe nint TryStartSignForWindow(KeyCredential credential, nint hwnd, IBuffer data)
    {
        if (credential is not IWinRTObject credentialObj || data is not IWinRTObject dataObj)
            return 0;
        nint withWindow = 0;
        nint bufferPtr = 0;
        try
        {
            if (credentialObj.NativeObject.TryAs(IidKeyCredentialWithWindow, out withWindow) < 0 || withWindow == 0)
                return 0;
            if (dataObj.NativeObject.TryAs(IidBuffer, out bufferPtr) < 0 || bufferPtr == 0)
                return 0;

            nint operation = 0;
            var vtable = *(nint**)withWindow;
            var requestSign = (delegate* unmanaged[Stdcall]<nint, ulong, nint, nint*, int>)vtable[6];
            var hr = requestSign(withWindow, (ulong)hwnd, bufferPtr, &operation);
            return hr >= 0 ? operation : 0;
        }
        finally
        {
            if (bufferPtr != 0) Marshal.Release(bufferPtr);
            if (withWindow != 0) Marshal.Release(withWindow);
        }
    }

    // Zero-reflection AOT-safe awaiter for raw WinRT IAsyncOperation<T> COM pointers.
    // Avoids MarshalInterface<IAsyncOperation<T>>.FromAbi which calls reflection-based RCW creation under Native AOT.
    private static async Task<T?> AwaitRawOperationAsync<T>(
        nint operation, Func<nint, T> fromAbi, CancellationToken cancellation) where T : class
    {
        nint asyncInfo = 0;
        nint resultAbi = 0;
        try
        {
            var infoIid = IidAsyncInfo;
            if (Marshal.QueryInterface(operation, in infoIid, out asyncInfo) < 0 || asyncInfo == 0)
                return null;

            while (true)
            {
                if (cancellation.IsCancellationRequested)
                {
                    CallAsyncInfoCancel(asyncInfo);
                    cancellation.ThrowIfCancellationRequested();
                }

                var status = GetAsyncInfoStatus(asyncInfo);
                if (status != AsyncStatus.Started)
                {
                    if (status == AsyncStatus.Canceled)
                        throw new OperationCanceledException(cancellation);
                    if (status == AsyncStatus.Error)
                    {
                        var hr = GetAsyncInfoErrorCode(asyncInfo);
                        Marshal.ThrowExceptionForHR(hr < 0 ? hr : unchecked((int)0x80004005));
                    }
                    resultAbi = GetOperationResultAbi(operation);
                    return resultAbi != 0 ? fromAbi(resultAbi) : null;
                }

                await Task.Delay(25, cancellation);
            }
        }
        finally
        {
            if (resultAbi != 0) Marshal.Release(resultAbi);
            if (asyncInfo != 0)
            {
                if (GetAsyncInfoStatus(asyncInfo) == AsyncStatus.Started)
                    CallAsyncInfoCancel(asyncInfo);
                CallAsyncInfoClose(asyncInfo);
                Marshal.Release(asyncInfo);
            }
            Marshal.Release(operation);
        }
    }

    private static unsafe AsyncStatus GetAsyncInfoStatus(nint asyncInfo)
    {
        var vtable = *(nint**)asyncInfo;
        var getStatus = (delegate* unmanaged[Stdcall]<nint, AsyncStatus*, int>)vtable[7];
        AsyncStatus status = AsyncStatus.Error;
        return getStatus(asyncInfo, &status) >= 0 ? status : AsyncStatus.Error;
    }

    private static unsafe int GetAsyncInfoErrorCode(nint asyncInfo)
    {
        var vtable = *(nint**)asyncInfo;
        var getError = (delegate* unmanaged[Stdcall]<nint, int*, int>)vtable[8];
        int errorCode = unchecked((int)0x80004005);
        return getError(asyncInfo, &errorCode) >= 0 ? errorCode : unchecked((int)0x80004005);
    }

    private static unsafe void CallAsyncInfoCancel(nint asyncInfo)
    {
        var vtable = *(nint**)asyncInfo;
        var cancel = (delegate* unmanaged[Stdcall]<nint, int>)vtable[9];
        cancel(asyncInfo);
    }

    private static unsafe void CallAsyncInfoClose(nint asyncInfo)
    {
        var vtable = *(nint**)asyncInfo;
        var close = (delegate* unmanaged[Stdcall]<nint, int>)vtable[10];
        close(asyncInfo);
    }

    private static unsafe nint GetOperationResultAbi(nint operation)
    {
        var vtable = *(nint**)operation;
        var getResults = (delegate* unmanaged[Stdcall]<nint, nint*, int>)vtable[8];
        nint result = 0;
        var hr = getResults(operation, &result);
        if (hr < 0) Marshal.ThrowExceptionForHR(hr);
        return result;
    }

    private static async Task<bool> IsSupportedAsync(CancellationToken cancellation)
    {
        try { return await KeyCredentialManager.IsSupportedAsync().AsTask(cancellation); }
        catch (Exception error) when (error is COMException or UnauthorizedAccessException or InvalidOperationException or OperationCanceledException) { return false; }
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
