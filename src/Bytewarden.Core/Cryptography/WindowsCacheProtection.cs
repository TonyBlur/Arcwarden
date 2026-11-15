using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Bytewarden.Core;

// DPAPI protects password-unlock metadata for the current Windows user. The
// snapshot and tokens separately require the user's password-derived vault key.
internal static class WindowsCacheProtection
{
    internal static byte[] Protect(byte[] value, byte[] entropy) => Transform(value, entropy, protect: true);
    internal static byte[] Unprotect(byte[] value, byte[] entropy) => Transform(value, entropy, protect: false);

    private static byte[] Transform(byte[] value, byte[] entropy, bool protect)
    {
        if (value.Length is <= 0 or > 65536 || entropy.Length != 32) throw new CryptographicException();
        var input = new DataBlob { Size = value.Length, Data = Marshal.AllocHGlobal(value.Length) };
        var binding = new DataBlob { Size = entropy.Length, Data = Marshal.AllocHGlobal(entropy.Length) };
        var output = new DataBlob();
        try
        {
            Marshal.Copy(value, 0, input.Data, value.Length);
            Marshal.Copy(entropy, 0, binding.Data, entropy.Length);
            var success = protect
                ? CryptProtectData(ref input, "Bytewarden vault cache", ref binding, IntPtr.Zero, IntPtr.Zero, 1, out output)
                : CryptUnprotectData(ref input, IntPtr.Zero, ref binding, IntPtr.Zero, IntPtr.Zero, 1, out output);
            if (!success || output.Size is <= 0 or > 65536) throw new CryptographicException("Windows could not protect or open cache metadata.");
            var result = new byte[output.Size];
            Marshal.Copy(output.Data, result, 0, result.Length);
            return result;
        }
        finally
        {
            Clear(input); Marshal.FreeHGlobal(input.Data);
            Clear(binding); Marshal.FreeHGlobal(binding.Data);
            if (output.Data != IntPtr.Zero) { Clear(output); LocalFree(output.Data); }
        }
    }

    private static void Clear(DataBlob blob)
    {
        for (var index = 0; index < blob.Size; index++) Marshal.WriteByte(blob.Data, index, 0);
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct DataBlob { public int Size; public IntPtr Data; }
    [DllImport("crypt32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptProtectData(ref DataBlob input, string description, ref DataBlob entropy,
        IntPtr reserved, IntPtr prompt, uint flags, out DataBlob output);
    [DllImport("crypt32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptUnprotectData(ref DataBlob input, IntPtr description, ref DataBlob entropy,
        IntPtr reserved, IntPtr prompt, uint flags, out DataBlob output);
    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);
}
