using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Bytewarden.Core;

internal static class EmailAddressGenerator
{
    private const string Alphabet = "abcdefghijklmnopqrstuvwxyz0123456789";

    internal static string? WebsiteLabel(Uri? uri)
    {
        if (uri is not { IsAbsoluteUri: true, Scheme: "http" or "https", UserInfo.Length: 0,
                HostNameType: UriHostNameType.Dns or UriHostNameType.IPv4 })
            return null;

        try
        {
            var host = uri.IdnHost.TrimEnd('.').ToLowerInvariant();
            return host.Length is > 0 and <= 64 && IsAsciiDnsName(host) ? host : null;
        }
        catch (UriFormatException) { return null; }
    }

    internal static string? PlusAddress(string email, string? website)
    {
        var mailbox = email.Trim();
        if (!AccountProfile.IsEmailValid(mailbox)) return null;
        var at = mailbox.LastIndexOf('@');
        if (at <= 0 || at == mailbox.Length - 1) return null;

        var local = mailbox[..at];
        var quoted = local.Length >= 2 && local[0] == '"' && local[^1] == '"';
        var tag = website ?? RandomLabel();
        var suffix = (local.Contains('+') ? "" : "+") + tag;
        var extended = quoted ? local[..^1] + suffix + '"' : local + suffix;
        return BuildAddress(extended, mailbox[(at + 1)..]);
    }

    internal static string? CatchAll(string domain, string? website)
    {
        var target = domain.Trim();
        if (target.StartsWith('@')) target = target[1..];
        return NormalizeDomain(target) is { } normalized
            ? BuildAddress(website ?? RandomLabel(), normalized)
            : null;
    }

    internal static string? NormalizeDomain(string? value)
    {
        var domain = value?.Trim() ?? "";
        if (domain.Length is < 3 or > 253 || domain.EndsWith('.') || !domain.Contains('.')
            || Uri.CheckHostName(domain) != UriHostNameType.Dns) return null;

        try
        {
            var ascii = new IdnMapping().GetAscii(domain).ToLowerInvariant();
            return ascii.Length <= 253 && IsAsciiDnsName(ascii) ? ascii : null;
        }
        catch (ArgumentException) { return null; }
    }

    private static bool IsAsciiDnsName(string value) => value.Split('.').All(label =>
        label.Length is > 0 and <= 63 && !label.StartsWith('-') && !label.EndsWith('-')
        && label.All(character => char.IsAsciiLetterOrDigit(character) || character == '-'));

    private static string? BuildAddress(string local, string domain)
    {
        if (Encoding.UTF8.GetByteCount(local) > 64) return null;
        var address = local + "@" + domain;
        return Encoding.UTF8.GetByteCount(address) <= 254 && AccountProfile.IsEmailValid(address) ? address : null;
    }

    private static string RandomLabel() => string.Create(8, Alphabet, static (characters, alphabet) =>
    {
        for (var index = 0; index < characters.Length; index++)
            characters[index] = alphabet[RandomNumberGenerator.GetInt32(alphabet.Length)];
    });
}
