using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;

namespace Arcwarden.Core;

internal sealed class PasswordExposureClient(HttpClient? transport = null)
{
    private const int MaxResponseBytes = 128 * 1024;
    private static readonly HttpClient DefaultHttp = new(new HttpClientHandler
    {
        AllowAutoRedirect = false,
        UseCookies = false,
    });
    private readonly HttpClient _http = transport ?? DefaultHttp;

    // SHA-1 is the public range-lookup protocol. It is not used for vault encryption.
    internal static (string Prefix, string Suffix) GetRange(string password)
    {
        var bytes = Encoding.UTF8.GetBytes(password);
        Span<byte> hash = stackalloc byte[20];
        Span<char> hex = stackalloc char[40];
        try
        {
            SHA1.HashData(bytes, hash);
            _ = Convert.TryToHexString(hash, hex, out _);
            return (new string(hex[..5]), new string(hex[5..]));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
            CryptographicOperations.ZeroMemory(hash);
            hex.Clear();
        }
    }

    internal async Task<bool> IsExposedAsync((string Prefix, string Suffix) range, CancellationToken cancellation)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        timeout.CancelAfter(TimeSpan.FromSeconds(8));
        using var request = new HttpRequestMessage(HttpMethod.Get, $"https://api.pwnedpasswords.com/range/{range.Prefix}");
        request.Headers.CacheControl = new CacheControlHeaderValue { NoStore = true };
        request.Headers.Add("Add-Padding", "true");
        request.Headers.UserAgent.ParseAdd("Arcwarden");
        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token).ConfigureAwait(false);
        if (response.StatusCode != HttpStatusCode.OK) throw new HttpRequestException("The password exposure service returned an error.");
        await response.Content.LoadIntoBufferAsync(MaxResponseBytes, timeout.Token).ConfigureAwait(false);
        var lines = await response.Content.ReadAsStringAsync(timeout.Token).ConfigureAwait(false);
        return ParseRange(lines, range.Suffix);
    }

    private static bool ParseRange(string response, string target)
    {
        var count = 0;
        var exposed = false;
        foreach (var line in response.AsSpan().EnumerateLines())
        {
            if (line.IsEmpty) continue;
            const int suffixLength = 35;
            if (line.Length <= suffixLength + 1 || line[suffixLength] != ':'
                || line[..suffixLength].ContainsAnyExcept("0123456789ABCDEFabcdef")
                || !ulong.TryParse(line[(suffixLength + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out var occurrences))
                throw new InvalidDataException("The password exposure response is incomplete or malformed.");
            count++;
            exposed |= occurrences > 0 && line[..suffixLength].Equals(target, StringComparison.OrdinalIgnoreCase);
        }
        if (count == 0) throw new InvalidDataException("The password exposure response is empty.");
        return exposed;
    }
}
