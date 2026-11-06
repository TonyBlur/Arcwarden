using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Bytewarden.Core;

internal sealed partial class ProcessProtectedKey : IDisposable
{
    private const uint SameProcess = 0;
    private byte[]? _protected;

    private ProcessProtectedKey(byte[] protectedKey) => _protected = protectedKey;

    public static ProcessProtectedKey? Seal(ReadOnlySpan<byte> key)
    {
        if (key.Length is not (32 or 64)) return null;
        var copy = key.ToArray();
        if (CryptProtectMemory(copy, (uint)copy.Length, SameProcess)) return new(copy);
        CryptographicOperations.ZeroMemory(copy);
        return null;
    }

    public byte[]? Open()
    {
        if (_protected is null) return null;
        var copy = _protected.ToArray();
        if (CryptUnprotectMemory(copy, (uint)copy.Length, SameProcess)) return copy;
        CryptographicOperations.ZeroMemory(copy);
        return null;
    }

    public void Dispose()
    {
        if (_protected is not null) CryptographicOperations.ZeroMemory(_protected);
        _protected = null;
    }

    [DllImport("crypt32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptProtectMemory([In, Out] byte[] data, uint length, uint flags);

    [DllImport("crypt32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptUnprotectMemory([In, Out] byte[] data, uint length, uint flags);
}
