using System.Text;

namespace Arcwarden.Core;

/// <summary>
/// Zero-dependency ISO/IEC 18004 QR Code matrix encoder (Byte mode, ECC Level M, Versions 1–16).
/// </summary>
public sealed class QrCodeMatrix
{
    private readonly bool[] _modules;

    public int Version { get; }
    public int Size { get; }

    public bool this[int row, int col] => _modules[row * Size + col];

    private QrCodeMatrix(int version, int size, bool[] modules)
    {
        Version = version;
        Size = size;
        _modules = modules;
    }

    private readonly record struct VersionSpec(
        int Version, int DataCodewords, int EccPerBlock,
        int Group1Blocks, int Group1Data, int Group2Blocks, int Group2Data, int[] AlignmentCenters);

    // ISO/IEC 18004 Table 9 & Annex E for Error Correction Level M (format indicator 0b00).
    private static readonly VersionSpec[] Specs =
    [
        new(1,  16,  10, 1, 16, 0, 0,  []),
        new(2,  28,  16, 1, 28, 0, 0,  [6, 18]),
        new(3,  44,  26, 1, 44, 0, 0,  [6, 22]),
        new(4,  64,  18, 2, 32, 0, 0,  [6, 26]),
        new(5,  86,  24, 2, 43, 0, 0,  [6, 30]),
        new(6,  108, 16, 4, 27, 0, 0,  [6, 34]),
        new(7,  124, 18, 4, 31, 0, 0,  [6, 22, 38]),
        new(8,  154, 22, 2, 38, 2, 39, [6, 24, 42]),
        new(9,  182, 22, 3, 36, 2, 37, [6, 26, 46]),
        new(10, 216, 26, 4, 43, 1, 44, [6, 28, 50]),
        new(11, 254, 30, 1, 50, 4, 51, [6, 30, 54]),
        new(12, 290, 22, 6, 36, 2, 37, [6, 32, 58]),
        new(13, 334, 22, 8, 37, 1, 38, [6, 34, 62]),
        new(14, 365, 24, 4, 40, 5, 41, [6, 26, 46, 66]),
        new(15, 415, 24, 5, 41, 5, 42, [6, 26, 48, 70]),
        new(16, 453, 28, 7, 45, 3, 46, [6, 26, 50, 74]),
    ];

    public static QrCodeMatrix? TryEncode(string text)
    {
        // Version 16 ECC-M holds at most 450 UTF-8 bytes; every UTF-16 char encodes to >= 1 UTF-8 byte.
        if (string.IsNullOrEmpty(text) || text.Length > 450) return null;
        var payload = Encoding.UTF8.GetBytes(text);
        VersionSpec? chosen = null;
        foreach (var candidate in Specs)
        {
            var countBits = candidate.Version <= 9 ? 8 : 16;
            var requiredBits = 4L + countBits + (long)payload.Length * 8L;
            if (requiredBits <= (long)candidate.DataCodewords * 8L)
            {
                chosen = candidate;
                break;
            }
        }
        if (chosen is not { } spec) return null;

        var dataCodewords = EncodeByteData(payload, spec);
        var stream = InterleaveBlocks(dataCodewords, spec);
        var size = 17 + spec.Version * 4;
        var functionMask = new bool[size * size];
        var baseModules = new bool[size * size];
        PlaceFunctionPatterns(baseModules, functionMask, size, spec);
        PlaceCodewords(baseModules, functionMask, size, stream);

        bool[]? bestModules = null;
        var bestPenalty = int.MaxValue;
        for (var mask = 0; mask < 8; mask++)
        {
            var candidate = (bool[])baseModules.Clone();
            ApplyMask(candidate, functionMask, size, mask);
            WriteFormatBits(candidate, size, mask);
            var penalty = EvaluatePenalty(candidate, size);
            if (penalty < bestPenalty)
            {
                bestPenalty = penalty;
                bestModules = candidate;
            }
        }

        return new QrCodeMatrix(spec.Version, size, bestModules!);
    }

    private static byte[] EncodeByteData(byte[] payload, VersionSpec spec)
    {
        var totalBits = spec.DataCodewords * 8;
        var data = new byte[spec.DataCodewords];
        var bitPos = 0;

        void AppendBits(int value, int length)
        {
            for (var i = length - 1; i >= 0; i--)
            {
                if (((value >> i) & 1) != 0)
                    data[bitPos >> 3] |= (byte)(1 << (7 - (bitPos & 7)));
                bitPos++;
            }
        }

        // Mode indicator: Byte mode (0100)
        AppendBits(0b0100, 4);
        // Character count indicator
        AppendBits(payload.Length, spec.Version <= 9 ? 8 : 16);
        foreach (var b in payload) AppendBits(b, 8);

        // Terminator (up to 4 zero bits)
        var terminator = Math.Min(4, totalBits - bitPos);
        bitPos += terminator;
        // Pad to byte boundary
        if ((bitPos & 7) != 0) bitPos += 8 - (bitPos & 7);

        // Pad codewords alternating 0xEC, 0x11
        var byteIndex = bitPos >> 3;
        var padToggle = false;
        while (byteIndex < data.Length)
        {
            data[byteIndex++] = padToggle ? (byte)0x11 : (byte)0xEC;
            padToggle = !padToggle;
        }
        return data;
    }

    private static byte[] InterleaveBlocks(byte[] data, VersionSpec spec)
    {
        var totalBlocks = spec.Group1Blocks + spec.Group2Blocks;
        var dataBlocks = new byte[totalBlocks][];
        var eccBlocks = new byte[totalBlocks][];
        var generator = BuildReedSolomonGenerator(spec.EccPerBlock);

        var offset = 0;
        var blockIndex = 0;
        for (var i = 0; i < spec.Group1Blocks; i++)
        {
            var block = data.AsSpan(offset, spec.Group1Data).ToArray();
            offset += spec.Group1Data;
            dataBlocks[blockIndex] = block;
            eccBlocks[blockIndex] = ComputeReedSolomonEcc(block, generator);
            blockIndex++;
        }
        for (var i = 0; i < spec.Group2Blocks; i++)
        {
            var block = data.AsSpan(offset, spec.Group2Data).ToArray();
            offset += spec.Group2Data;
            dataBlocks[blockIndex] = block;
            eccBlocks[blockIndex] = ComputeReedSolomonEcc(block, generator);
            blockIndex++;
        }

        var result = new byte[spec.DataCodewords + totalBlocks * spec.EccPerBlock];
        var pos = 0;
        var maxDataLen = Math.Max(spec.Group1Data, spec.Group2Data);
        for (var i = 0; i < maxDataLen; i++)
        {
            for (var b = 0; b < totalBlocks; b++)
                if (i < dataBlocks[b].Length) result[pos++] = dataBlocks[b][i];
        }
        for (var i = 0; i < spec.EccPerBlock; i++)
        {
            for (var b = 0; b < totalBlocks; b++)
                result[pos++] = eccBlocks[b][i];
        }
        return result;
    }

    private static byte[] BuildReedSolomonGenerator(int degree)
    {
        var poly = new byte[degree];
        poly[degree - 1] = 1;
        byte root = 1;
        for (var i = 0; i < degree; i++)
        {
            for (var j = 0; j < degree; j++)
            {
                poly[j] = GfMultiply(poly[j], root);
                if (j + 1 < degree) poly[j] ^= poly[j + 1];
            }
            root = GfMultiply(root, 0x02);
        }
        return poly;
    }

    internal static byte[] ComputeReedSolomonEcc(ReadOnlySpan<byte> data, ReadOnlySpan<byte> generator)
    {
        var ecc = new byte[generator.Length];
        foreach (var b in data)
        {
            var factor = (byte)(b ^ ecc[0]);
            Buffer.BlockCopy(ecc, 1, ecc, 0, ecc.Length - 1);
            ecc[^1] = 0;
            for (var i = 0; i < generator.Length; i++)
                ecc[i] ^= GfMultiply(generator[i], factor);
        }
        return ecc;
    }

    internal static byte GfMultiply(byte a, byte b)
    {
        int result = 0;
        for (var i = 7; i >= 0; i--)
        {
            result = (result << 1) ^ ((result >> 7) * 0x11D);
            if (((b >> i) & 1) != 0) result ^= a;
        }
        return (byte)result;
    }

    private static void PlaceFunctionPatterns(bool[] modules, bool[] function, int size, VersionSpec spec)
    {
        void SetFn(int r, int c, bool dark)
        {
            if ((uint)r >= (uint)size || (uint)c >= (uint)size) return;
            modules[r * size + c] = dark;
            function[r * size + c] = true;
        }

        // Finder patterns + 1-module separators
        void DrawFinder(int centerRow, int centerCol)
        {
            for (var dy = -4; dy <= 4; dy++)
            {
                for (var dx = -4; dx <= 4; dx++)
                {
                    var dist = Math.Max(Math.Abs(dx), Math.Abs(dy));
                    var dark = dist != 2 && dist != 4;
                    SetFn(centerRow + dy, centerCol + dx, dark);
                }
            }
        }

        DrawFinder(3, 3);
        DrawFinder(3, size - 4);
        DrawFinder(size - 4, 3);

        // Timing patterns
        for (var i = 0; i < size; i++)
        {
            if (!function[6 * size + i]) SetFn(6, i, (i & 1) == 0);
            if (!function[i * size + 6]) SetFn(i, 6, (i & 1) == 0);
        }

        // Alignment patterns
        var centers = spec.AlignmentCenters;
        for (var i = 0; i < centers.Length; i++)
        {
            for (var j = 0; j < centers.Length; j++)
            {
                if ((i == 0 && j == 0) || (i == 0 && j == centers.Length - 1) || (i == centers.Length - 1 && j == 0))
                    continue;
                var cr = centers[i];
                var cc = centers[j];
                for (var dy = -2; dy <= 2; dy++)
                    for (var dx = -2; dx <= 2; dx++)
                        SetFn(cr + dy, cc + dx, Math.Max(Math.Abs(dx), Math.Abs(dy)) != 1);
            }
        }

        // Reserve format information strips + fixed dark module
        for (var i = 0; i <= 8; i++)
        {
            if (i != 6)
            {
                SetFn(8, i, false);
                SetFn(i, 8, false);
            }
        }
        for (var i = 0; i < 8; i++)
        {
            SetFn(8, size - 1 - i, false);
            SetFn(size - 1 - i, 8, false);
        }
        SetFn(size - 8, 8, true);

        // Version information (Versions >= 7)
        if (spec.Version >= 7)
        {
            var rem = spec.Version;
            for (var i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >> 11) * 0x1F25);
            var bits = (spec.Version << 12) | rem;
            for (var i = 0; i < 18; i++)
            {
                var dark = ((bits >> i) & 1) != 0;
                var a = size - 11 + (i % 3);
                var b = i / 3;
                SetFn(a, b, dark);
                SetFn(b, a, dark);
            }
        }
    }

    private static void PlaceCodewords(bool[] modules, bool[] function, int size, byte[] stream)
    {
        var bitIndex = 0;
        var totalBits = stream.Length * 8;
        var upward = true;
        for (var right = size - 1; right >= 1; right -= 2)
        {
            if (right == 6) right = 5;
            for (var step = 0; step < size; step++)
            {
                var row = upward ? size - 1 - step : step;
                for (var dx = 0; dx < 2; dx++)
                {
                    var col = right - dx;
                    var idx = row * size + col;
                    if (function[idx]) continue;
                    var dark = false;
                    if (bitIndex < totalBits)
                    {
                        dark = ((stream[bitIndex >> 3] >> (7 - (bitIndex & 7))) & 1) != 0;
                        bitIndex++;
                    }
                    modules[idx] = dark;
                }
            }
            upward = !upward;
        }
    }

    internal static bool MaskBit(int mask, int row, int col) => mask switch
    {
        0 => (row + col) % 2 == 0,
        1 => row % 2 == 0,
        2 => col % 3 == 0,
        3 => (row + col) % 3 == 0,
        4 => ((row / 2) + (col / 3)) % 2 == 0,
        5 => (row * col) % 2 + (row * col) % 3 == 0,
        6 => ((row * col) % 2 + (row * col) % 3) % 2 == 0,
        _ => ((row + col) % 2 + (row * col) % 3) % 2 == 0,
    };

    private static void ApplyMask(bool[] modules, bool[] function, int size, int mask)
    {
        for (var r = 0; r < size; r++)
        {
            for (var c = 0; c < size; c++)
            {
                var idx = r * size + c;
                if (!function[idx] && MaskBit(mask, r, c))
                    modules[idx] = !modules[idx];
            }
        }
    }

    private static void WriteFormatBits(bool[] modules, int size, int mask)
    {
        // Level M indicator is 0b00
        var data = (0b00 << 3) | mask;
        var rem = data;
        for (var i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >> 9) * 0x537);
        var bits = ((data << 10) | rem) ^ 0x5412;

        // First copy around top-left finder
        for (var i = 0; i <= 5; i++) modules[i * size + 8] = ((bits >> i) & 1) != 0;
        modules[7 * size + 8] = ((bits >> 6) & 1) != 0;
        modules[8 * size + 8] = ((bits >> 7) & 1) != 0;
        modules[8 * size + 7] = ((bits >> 8) & 1) != 0;
        for (var i = 9; i < 15; i++) modules[8 * size + (14 - i)] = ((bits >> i) & 1) != 0;

        // Second copy along top-right and bottom-left finders
        for (var i = 0; i < 8; i++) modules[8 * size + (size - 1 - i)] = ((bits >> i) & 1) != 0;
        for (var i = 8; i < 15; i++) modules[(size - 15 + i) * size + 8] = ((bits >> i) & 1) != 0;
        modules[(size - 8) * size + 8] = true;
    }

    private static int EvaluatePenalty(bool[] modules, int size)
    {
        var penalty = 0;
        var darkCount = 0;

        // Rule 1 (runs >= 5) & Rule 3 (finder-like pattern 1:1:3:1:1) on rows and columns
        for (var r = 0; r < size; r++)
        {
            var runColor = false;
            var runLen = 0;
            for (var c = 0; c < size; c++)
            {
                var dark = modules[r * size + c];
                if (dark) darkCount++;
                if (c == 0 || dark != runColor)
                {
                    if (runLen >= 5) penalty += 3 + (runLen - 5);
                    runColor = dark;
                    runLen = 1;
                }
                else runLen++;
            }
            if (runLen >= 5) penalty += 3 + (runLen - 5);

            for (var c = 0; c <= size - 11; c++)
            {
                if (MatchesFinderPatternRow(modules, size, r, c)) penalty += 40;
            }
        }

        for (var c = 0; c < size; c++)
        {
            var runColor = false;
            var runLen = 0;
            for (var r = 0; r < size; r++)
            {
                var dark = modules[r * size + c];
                if (r == 0 || dark != runColor)
                {
                    if (runLen >= 5) penalty += 3 + (runLen - 5);
                    runColor = dark;
                    runLen = 1;
                }
                else runLen++;
            }
            if (runLen >= 5) penalty += 3 + (runLen - 5);

            for (var r = 0; r <= size - 11; r++)
            {
                if (MatchesFinderPatternCol(modules, size, r, c)) penalty += 40;
            }
        }

        // Rule 2: 2x2 blocks of same color
        for (var r = 0; r < size - 1; r++)
        {
            for (var c = 0; c < size - 1; c++)
            {
                var color = modules[r * size + c];
                if (color == modules[r * size + c + 1]
                    && color == modules[(r + 1) * size + c]
                    && color == modules[(r + 1) * size + c + 1])
                    penalty += 3;
            }
        }

        // Rule 4: Balance of dark modules relative to 50%
        var total = size * size;
        var k = Math.Abs(darkCount * 20 - total * 10) / total;
        penalty += k * 10;

        return penalty;
    }

    private static bool MatchesFinderPatternRow(bool[] m, int size, int r, int c)
    {
        var row = r * size + c;
        // 10111010000 or 00001011101
        return (m[row] && !m[row + 1] && m[row + 2] && m[row + 3] && m[row + 4] && !m[row + 5] && m[row + 6]
                && !m[row + 7] && !m[row + 8] && !m[row + 9] && !m[row + 10])
            || (!m[row] && !m[row + 1] && !m[row + 2] && !m[row + 3] && m[row + 4] && !m[row + 5] && m[row + 6]
                && m[row + 7] && m[row + 8] && !m[row + 9] && m[row + 10]);
    }

    private static bool MatchesFinderPatternCol(bool[] m, int size, int r, int c)
    {
        bool At(int dr) => m[(r + dr) * size + c];
        return (At(0) && !At(1) && At(2) && At(3) && At(4) && !At(5) && At(6) && !At(7) && !At(8) && !At(9) && !At(10))
            || (!At(0) && !At(1) && !At(2) && !At(3) && At(4) && !At(5) && At(6) && At(7) && At(8) && !At(9) && At(10));
    }
}
