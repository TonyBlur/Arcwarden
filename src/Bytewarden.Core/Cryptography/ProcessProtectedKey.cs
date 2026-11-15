using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Bytewarden.Core;

internal sealed partial class ProcessProtectedKey : IDisposable
{
    private const uint SameProcess = 0;
    private readonly int _length;
    private byte[]? _protected;

    private ProcessProtectedKey(byte[] protectedKey, int length)
    {
        _protected = protectedKey;
        _length = length;
    }

    public static ProcessProtectedKey? Seal(ReadOnlySpan<byte> key)
    {
        if (key.Length is not (32 or 64))
        {
            try { BitwardenCoseCrypto.ValidateKey(key); }
            catch (CryptographicException) { return null; }
        }

        // Windows protects only complete 16-byte blocks. Preserve the actual encoded key length.
        var copy = new byte[(key.Length + 15) & ~15];
        key.CopyTo(copy);
        if (CryptProtectMemory(copy, (uint)copy.Length, SameProcess)) return new(copy, key.Length);
        CryptographicOperations.ZeroMemory(copy);
        return null;
    }

    public byte[]? Open()
    {
        if (_protected is null) return null;
        var copy = _protected.ToArray();
        try
        {
            if (!CryptUnprotectMemory(copy, (uint)copy.Length, SameProcess)) return null;
            if (copy.Length == _length)
            {
                var clear = copy;
                copy = [];
                return clear;
            }
            return copy.AsSpan(0, _length).ToArray();
        }
        finally { CryptographicOperations.ZeroMemory(copy); }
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
