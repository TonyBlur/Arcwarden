using System.Text;
using Arcwarden.Core;

internal static class QrCodeChecks
{
    public static void Run()
    {
        // Round-trip encode -> full ISO/IEC 18004 decode (including format info, unmask, block de-interleave, RS check, byte decode).
        string[] samples =
        [
            "HELLO",
            "otpauth://totp/GitHub:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub",
            "https://vault.bitwarden.com/#/send/AbCdEfGhIjKlMnOpQrStUv/0123456789abcdef0123456789abcdef",
            "otpauth://totp/%E6%94%AF%E4%BB%98%E5%AE%9D:user%40example.com?secret=MFRGGZDFMZTWQ2LK&issuer=%E6%94%AF%E4%BB%98%E5%AE%9D&period=30&digits=6",
            new string('A', 120), // Version 7+ (exercises version info BCH bits)
            new string('B', 220), // Version 10+ (exercises 16-bit byte count indicator & multi-group interleaving)
            new string('C', 430), // Version 16 (near max capacity)
        ];

        foreach (var text in samples)
        {
            var matrix = QrCodeMatrix.TryEncode(text) ?? throw new Exception($"Failed to encode QR payload of length {text.Length}.");
            VerifyFinderAndTiming(matrix);
            var decoded = DecodeBytePayload(matrix);
            Check(decoded == text, $"Decoded QR payload mismatch for version {matrix.Version}: expected length {text.Length}, got '{decoded}'.");
        }

        // Empty or oversized payloads return null gracefully.
        Check(QrCodeMatrix.TryEncode("") is null, "Empty payload must return null.");
        Check(QrCodeMatrix.TryEncode(new string('X', 600)) is null, "Oversized payload must return null.");

        // TOTP URI builder checks.
        var built = Totp.BuildOtpAuthUri("jbsw y3dp-ehpk 3pxp", "GitHub", "alice@example.com");
        Check(built == "otpauth://totp/GitHub:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub",
            $"Unexpected otpauth URI: {built}");
        const string existingUri = "otpauth://totp/Custom:bob?secret=JBSWY3DPEHPK3PXP&digits=8&algorithm=SHA256";
        Check(Totp.BuildOtpAuthUri(existingUri, "Ignored", "Ignored") == existingUri,
            "Existing otpauth:// URI must be preserved.");
        const string steamUri = "steam://JBSWY3DPEHPK3PXP";
        Check(Totp.BuildOtpAuthUri(steamUri, "Steam", "gamer") == steamUri,
            "Steam URI must be preserved.");
        Check(Totp.BuildOtpAuthUri("not-valid!!!", "X", "Y") is null, "Invalid TOTP secret must return null.");

        Console.WriteLine("PASS: ISO/IEC 18004 QR encoder round-trips Versions 1–16 with verified Reed-Solomon ECC and builds otpauth URIs.");
    }

    private static void VerifyFinderAndTiming(QrCodeMatrix m)
    {
        var s = m.Size;
        Check(m[s - 8, 8], "Fixed dark module at (size-8, 8) must be dark.");
        for (var i = 8; i < s - 8; i++)
        {
            Check(m[6, i] == ((i & 1) == 0), $"Horizontal timing module (6,{i}) mismatch.");
            Check(m[i, 6] == ((i & 1) == 0), $"Vertical timing module ({i},6) mismatch.");
        }
    }

    private static string DecodeBytePayload(QrCodeMatrix m)
    {
        var s = m.Size;
        // Read format bits copy 1 & copy 2 and verify they agree
        var f1 = 0;
        for (var i = 0; i <= 5; i++) if (m[i, 8]) f1 |= 1 << i;
        if (m[7, 8]) f1 |= 1 << 6;
        if (m[8, 8]) f1 |= 1 << 7;
        if (m[8, 7]) f1 |= 1 << 8;
        for (var i = 9; i < 15; i++) if (m[8, 14 - i]) f1 |= 1 << i;

        var f2 = 0;
        for (var i = 0; i < 8; i++) if (m[8, s - 1 - i]) f2 |= 1 << i;
        for (var i = 8; i < 15; i++) if (m[s - 15 + i, 8]) f2 |= 1 << i;
        Check(f1 == f2, $"Format info copies disagree: {f1:X4} vs {f2:X4}");

        var unmaskedFormat = f1 ^ 0x5412;
        var data5 = unmaskedFormat >> 10;
        var rem = data5;
        for (var i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >> 9) * 0x537);
        Check(((data5 << 10) | rem) == unmaskedFormat, "Format info BCH check failed.");
        var eccLevel = data5 >> 3;
        var mask = data5 & 7;
        Check(eccLevel == 0, $"Expected ECC Level M (0), got {eccLevel}.");

        // Rebuild function mask to extract unmasked codewords in zigzag order
        var fn = BuildFunctionMask(m.Version, s);
        if (m.Version >= 7)
        {
            var v1 = 0;
            var v2 = 0;
            for (var i = 0; i < 18; i++)
            {
                var a = s - 11 + (i % 3);
                var b = i / 3;
                if (m[a, b]) v1 |= 1 << i;
                if (m[b, a]) v2 |= 1 << i;
            }
            Check(v1 == v2 && (v1 >> 12) == m.Version, $"Version info mismatch for V{m.Version}.");
        }

        var bits = new List<bool>();
        var upward = true;
        for (var right = s - 1; right >= 1; right -= 2)
        {
            if (right == 6) right = 5;
            for (var step = 0; step < s; step++)
            {
                var row = upward ? s - 1 - step : step;
                for (var dx = 0; dx < 2; dx++)
                {
                    var col = right - dx;
                    if (fn[row * s + col]) continue;
                    var bit = m[row, col];
                    if (QrCodeMatrix.MaskBit(mask, row, col)) bit = !bit;
                    bits.Add(bit);
                }
            }
            upward = !upward;
        }

        var raw = new byte[bits.Count / 8];
        for (var i = 0; i < raw.Length; i++)
        {
            byte val = 0;
            for (var b = 0; b < 8; b++)
                val = (byte)((val << 1) | (bits[i * 8 + b] ? 1 : 0));
            raw[i] = val;
        }

        // De-interleave blocks and verify Reed-Solomon ECC for every block
        var (dataCw, eccPerBlock, g1Count, g1Data, g2Count, g2Data) = LevelMSpec(m.Version);
        var totalBlocks = g1Count + g2Count;
        var dataBlocks = new byte[totalBlocks][];
        var eccBlocks = new byte[totalBlocks][];
        for (var b = 0; b < totalBlocks; b++)
        {
            dataBlocks[b] = new byte[b < g1Count ? g1Data : g2Data];
            eccBlocks[b] = new byte[eccPerBlock];
        }

        var pos = 0;
        var maxData = Math.Max(g1Data, g2Data);
        for (var i = 0; i < maxData; i++)
            for (var b = 0; b < totalBlocks; b++)
                if (i < dataBlocks[b].Length) dataBlocks[b][i] = raw[pos++];
        for (var i = 0; i < eccPerBlock; i++)
            for (var b = 0; b < totalBlocks; b++)
                eccBlocks[b][i] = raw[pos++];

        // Verify RS syndromes = 0 for all blocks using GF(256) evaluation at alpha^0 .. alpha^(ecc-1)
        for (var b = 0; b < totalBlocks; b++)
        {
            var codeword = new byte[dataBlocks[b].Length + eccPerBlock];
            dataBlocks[b].CopyTo(codeword, 0);
            eccBlocks[b].CopyTo(codeword, dataBlocks[b].Length);
            byte root = 1;
            for (var j = 0; j < eccPerBlock; j++)
            {
                byte syndrome = 0;
                foreach (var c in codeword)
                    syndrome = (byte)(QrCodeMatrix.GfMultiply(syndrome, root) ^ c);
                Check(syndrome == 0, $"Reed-Solomon syndrome non-zero for V{m.Version} block {b} root {j}.");
                root = QrCodeMatrix.GfMultiply(root, 0x02);
            }
        }

        var stream = new byte[dataCw];
        var off = 0;
        foreach (var blk in dataBlocks)
        {
            blk.CopyTo(stream, off);
            off += blk.Length;
        }

        var readPos = 0;
        int ReadBits(int count)
        {
            var v = 0;
            for (var i = 0; i < count; i++)
            {
                v = (v << 1) | ((stream[readPos >> 3] >> (7 - (readPos & 7))) & 1);
                readPos++;
            }
            return v;
        }

        var mode = ReadBits(4);
        Check(mode == 0b0100, $"Expected Byte mode (4), got {mode}.");
        var len = ReadBits(m.Version <= 9 ? 8 : 16);
        var bytes = new byte[len];
        for (var i = 0; i < len; i++) bytes[i] = (byte)ReadBits(8);
        return Encoding.UTF8.GetString(bytes);
    }

    private static (int Data, int Ecc, int G1, int G1D, int G2, int G2D) LevelMSpec(int v) => v switch
    {
        1 => (16, 10, 1, 16, 0, 0),
        2 => (28, 16, 1, 28, 0, 0),
        3 => (44, 26, 1, 44, 0, 0),
        4 => (64, 18, 2, 32, 0, 0),
        5 => (86, 24, 2, 43, 0, 0),
        6 => (108, 16, 4, 27, 0, 0),
        7 => (124, 18, 4, 31, 0, 0),
        8 => (154, 22, 2, 38, 2, 39),
        9 => (182, 22, 3, 36, 2, 37),
        10 => (216, 26, 4, 43, 1, 44),
        11 => (254, 30, 1, 50, 4, 51),
        12 => (290, 22, 6, 36, 2, 37),
        13 => (334, 22, 8, 37, 1, 38),
        14 => (365, 24, 4, 40, 5, 41),
        15 => (415, 24, 5, 41, 5, 42),
        16 => (453, 28, 7, 45, 3, 46),
        _ => throw new ArgumentOutOfRangeException(nameof(v)),
    };

    private static bool[] BuildFunctionMask(int version, int size)
    {
        var fn = new bool[size * size];
        void Mark(int r, int c) { if ((uint)r < (uint)size && (uint)c < (uint)size) fn[r * size + c] = true; }
        void Finder(int cr, int cc) { for (var dy = -4; dy <= 4; dy++) for (var dx = -4; dx <= 4; dx++) Mark(cr + dy, cc + dx); }
        Finder(3, 3); Finder(3, size - 4); Finder(size - 4, 3);
        for (var i = 0; i < size; i++) { Mark(6, i); Mark(i, 6); }
        int[] centers = version switch
        {
            1 => [], 2 => [6, 18], 3 => [6, 22], 4 => [6, 26], 5 => [6, 30], 6 => [6, 34],
            7 => [6, 22, 38], 8 => [6, 24, 42], 9 => [6, 26, 46], 10 => [6, 28, 50],
            11 => [6, 30, 54], 12 => [6, 32, 58], 13 => [6, 34, 62], 14 => [6, 26, 46, 66],
            15 => [6, 26, 48, 70], 16 => [6, 26, 50, 74], _ => [],
        };
        for (var i = 0; i < centers.Length; i++)
            for (var j = 0; j < centers.Length; j++)
            {
                if ((i == 0 && j == 0) || (i == 0 && j == centers.Length - 1) || (i == centers.Length - 1 && j == 0)) continue;
                for (var dy = -2; dy <= 2; dy++) for (var dx = -2; dx <= 2; dx++) Mark(centers[i] + dy, centers[j] + dx);
            }
        for (var i = 0; i <= 8; i++) { Mark(8, i); Mark(i, 8); }
        for (var i = 0; i < 8; i++) { Mark(8, size - 1 - i); Mark(size - 1 - i, 8); }
        if (version >= 7)
            for (var i = 0; i < 18; i++) { Mark(size - 11 + (i % 3), i / 3); Mark(i / 3, size - 11 + (i % 3)); }
        return fn;
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new Exception(message);
    }
}
