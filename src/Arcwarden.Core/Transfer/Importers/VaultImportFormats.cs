using System.Globalization;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using System.Xml;
using System.Xml.Linq;

namespace Arcwarden.Core;

public sealed partial class VaultSession
{
    private static XDocument ReadImportXml(byte[] data, LoadOptions options = LoadOptions.None, int offset = 0)
    {
        using var input = new MemoryStream(data, offset, data.Length - offset, writable: false);
        using var reader = XmlReader.Create(input, new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = MaxTransferBytes,
        });
        return XDocument.Load(reader, options);
    }

    private static JsonObject ReadImportArchive(byte[] data, string entryPath, string? alternatePath, CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        if (!data.AsSpan().StartsWith("PK\u0003\u0004"u8)) return ParseJson(data);
        using var archive = new ZipArchive(new MemoryStream(data, writable: false), ZipArchiveMode.Read);
        var records = archive.Entries.Where(entry => entry.FullName == entryPath || entry.FullName == alternatePath).Take(2).ToArray();
        if (records.Length != 1) throw new VaultInputException();
        return ReadImportArchiveEntry(records[0], ParseJson, cancellation);
    }

    private static T ReadImportArchiveEntry<T>(ZipArchiveEntry entry, Func<byte[], T> parse, CancellationToken cancellation)
    {
        if (entry.Length is <= 0 or > MaxTransferBytes) throw new VaultInputException();
        var buffer = new byte[65536];
        using var output = new MemoryStream(Math.Min((int)entry.Length, 65536));
        byte[]? bytes = null;
        try
        {
            using var input = entry.Open();
            while (true)
            {
                cancellation.ThrowIfCancellationRequested();
                var read = input.Read(buffer, 0, buffer.Length);
                if (read == 0) break;
                if (output.Length + read > MaxTransferBytes) throw new VaultInputException();
                output.Write(buffer, 0, read);
            }
            if (output.Length == 0) throw new VaultInputException();
            bytes = output.ToArray();
            return parse(bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
            if (bytes is not null) CryptographicOperations.ZeroMemory(bytes);
            if (output.TryGetBuffer(out var seg) && seg.Array is not null)
                CryptographicOperations.ZeroMemory(seg.Array);
        }
    }

    private static void AddImportedNameParts(JsonObject target, string? name, string? firstName = null, string? middleName = null, string? lastName = null, bool passport = false)
    {
        var parts = name?.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries) ?? [];
        var first = parts.FirstOrDefault() ?? firstName;
        var middle = parts.Length > 2 ? string.Join(' ', parts[1..^1])
            : middleName;
        var last = parts.Length > 1 ? parts[^1] : lastName;
        if (passport)
        {
            target["givenName"] = first is null ? middle : middle is null ? first : $"{first} {middle}";
            target["surname"] = last;
        }
        else
        {
            target["firstName"] = first;
            target["middleName"] = middle;
            target["lastName"] = last;
        }
    }

    private static void AddImportedField(JsonArray fields, string name, string? value, bool hidden = false)
    {
        if (string.IsNullOrEmpty(value)) return;
        if (fields.Count >= 1000) throw new VaultInputException();
        fields.Add((JsonNode)new JsonObject { ["name"] = name, ["value"] = value, ["type"] = hidden ? 1 : 0 });
    }

    private static string NormalizeImportedBankType(string value, string? fallback = null) => value.Trim().ToLowerInvariant() switch
    {
        "checking" => "checking", "savings" => "savings", "certificate of deposit" or "certificateofdeposit" => "certificateOfDeposit",
        "line of credit" or "lineofcredit" => "lineOfCredit", "investment brokerage" or "investmentbrokerage" => "investmentBrokerage",
        "money market" or "moneymarket" => "moneyMarket", "other" => "other", _ => fallback ?? value,
    };

    private static bool TryReadImportedCardExpiration(string expiration, JsonObject card)
    {
        var parts = expiration.Split('/', StringSplitOptions.TrimEntries);
        if (parts is not [var monthText, var yearText] || monthText.Length is not (1 or 2) || yearText.Length is not (2 or 4)
            || !int.TryParse(monthText, NumberStyles.None, CultureInfo.InvariantCulture, out var month) || month is < 1 or > 12
            || !int.TryParse(yearText, NumberStyles.None, CultureInfo.InvariantCulture, out var year) || yearText.Length == 4 && year < 1900)
            return false;

        card["expMonth"] = month.ToString(CultureInfo.InvariantCulture);
        card["expYear"] = (yearText.Length == 2 ? year + 2000 : year).ToString(CultureInfo.InvariantCulture);
        return true;
    }

    private static string NormalizeBareImportedUri(string input)
    {
        var url = input.Trim();
        if (url.Contains("://", StringComparison.Ordinal)) return url;
        var withScheme = "http://" + url;
        return Uri.TryCreate(withScheme, UriKind.Absolute, out var address) && address.Host.Length > 0 && address.UserInfo.Length == 0
            ? withScheme : url;
    }

    private static string? InferImportedCardBrand(string? number)
    {
        if (number is null) return null;
        var digits = string.Concat(number.Where(char.IsAsciiDigit));
        if (digits.Length < 4 || !int.TryParse(digits.AsSpan(0, 4), NumberStyles.None, CultureInfo.InvariantCulture, out var prefix))
            return null;
        return prefix switch
        {
            >= 4000 and < 5000 => "Visa",
            >= 5100 and < 5600 or >= 2221 and <= 2720 => "Mastercard",
            >= 3400 and < 3500 or >= 3700 and < 3800 => "Amex",
            6011 or >= 6440 and < 6600 => "Discover",
            >= 3528 and <= 3589 => "JCB",
            _ => null,
        };
    }
}
