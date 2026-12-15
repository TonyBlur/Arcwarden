using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace Arcwarden.Core;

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

        return Protect(key);
    }

    internal static ProcessProtectedKey? SealPassword(string password)
    {
        var data = Encoding.UTF8.GetBytes(password);
        try { return data.Length == 0 ? null : Protect(data); }
        finally { CryptographicOperations.ZeroMemory(data); }
    }

    private static ProcessProtectedKey? Protect(ReadOnlySpan<byte> data)
    {
        // Windows protects only complete 16-byte blocks.
        var copy = new byte[(data.Length + 15) & ~15];
        data.CopyTo(copy);
        if (CryptProtectMemory(copy, (uint)copy.Length, SameProcess)) return new(copy, data.Length);
        CryptographicOperations.ZeroMemory(copy);
        return null;
    }

    internal int Length => _length;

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
