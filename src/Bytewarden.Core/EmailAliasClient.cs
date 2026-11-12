using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Bytewarden.Core;

public enum AliasProvider { SimpleLogin, AddyIo, FirefoxRelay, Fastmail, ForwardEmail, DuckDuckGo }
public enum AliasProblem { InvalidKey, InvalidDomain, InvalidServer, UntrustedServer, Denied, RateLimited, Unavailable, InvalidResponse }
public sealed class EmailAliasException(AliasProblem problem) : Exception
{
    public AliasProblem Problem { get; } = problem;
}

public sealed class EmailAliasClient
{
    private const string FastmailCapability = "https://www.fastmail.com/dev/maskedemail";
    private static readonly HttpClient DefaultHttp = new(new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false });
    private readonly HttpClient _http;

    public EmailAliasClient() : this(DefaultHttp) { }
    internal EmailAliasClient(HttpClient http) => _http = http;

    public static bool SupportsCustomServer(AliasProvider provider) => provider is AliasProvider.SimpleLogin or AliasProvider.AddyIo;
    public static bool RequiresDomain(AliasProvider provider) => provider is AliasProvider.AddyIo or AliasProvider.ForwardEmail;

    public static string NormalizeServer(AliasProvider provider, string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return provider switch
        {
            AliasProvider.SimpleLogin => "https://app.simplelogin.io",
            AliasProvider.AddyIo => "https://app.addy.io",
            AliasProvider.FirefoxRelay => "https://relay.firefox.com",
            AliasProvider.Fastmail => "https://api.fastmail.com",
            AliasProvider.ForwardEmail => "https://api.forwardemail.net",
            AliasProvider.DuckDuckGo => "https://quack.duckduckgo.com",
            _ => throw new EmailAliasException(AliasProblem.InvalidServer),
        };

        var input = value.Trim();
        if (!SupportsCustomServer(provider) || input.Length > 1024 || input.Contains('\\')
            || input.Any(char.IsControl) || !Uri.TryCreate(input, UriKind.Absolute, out var uri)
            || uri.Scheme is not ("https" or "http") || uri.HostNameType is UriHostNameType.Unknown or UriHostNameType.Basic
            || uri.UserInfo.Length != 0 || input.Contains('?') || input.Contains('#'))
            throw new EmailAliasException(AliasProblem.InvalidServer);
        return uri.AbsoluteUri.TrimEnd('/');
    }

    public static bool RequiresTrust(string endpoint)
    {
        var uri = new Uri(endpoint, UriKind.Absolute);
        if (uri.Scheme == "http" || uri.IsLoopback) return true;
        var host = uri.IdnHost.Trim('[', ']', '.');
        if (!IPAddress.TryParse(host, out var address))
            return !host.Contains('.') || host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase)
                || host.EndsWith(".local", StringComparison.OrdinalIgnoreCase);
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        if (IPAddress.IsLoopback(address)) return true;
        if (address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
            return address.IsIPv6LinkLocal || address.IsIPv6SiteLocal || address.IsIPv6UniqueLocal
                || address.IsIPv6Multicast || address.Equals(IPAddress.IPv6Any);

        var bytes = address.GetAddressBytes();
        return bytes[0] is 0 or 10 or 127 or >= 224
            || bytes[0] == 169 && bytes[1] == 254 || bytes[0] == 172 && bytes[1] is >= 16 and <= 31
            || bytes[0] == 192 && bytes[1] == 168 || bytes[0] == 100 && bytes[1] is >= 64 and <= 127;
    }

    public static string NormalizeDomain(string? value)
    {
        var domain = value?.Trim() ?? "";
        if (domain.Length is < 3 or > 253 || domain.EndsWith('.') || !domain.Contains('.')
            || Uri.CheckHostName(domain) != UriHostNameType.Dns)
            throw new EmailAliasException(AliasProblem.InvalidDomain);
        try
        {
            var ascii = new System.Globalization.IdnMapping().GetAscii(domain).ToLowerInvariant();
            if (ascii.Split('.').Any(label => label.Length == 0 || label.StartsWith('-') || label.EndsWith('-')
                || label.Any(character => !char.IsAsciiLetterOrDigit(character) && character != '-')))
                throw new EmailAliasException(AliasProblem.InvalidDomain);
            return ascii;
        }
        catch (ArgumentException) { throw new EmailAliasException(AliasProblem.InvalidDomain); }
    }

    internal static bool IsKeyValid(string value) => value.Length is > 0 and <= 2048
        && value.All(character => character is >= '!' and <= '~');

    public async Task<string> CreateAsync(AliasProvider provider, string apiKey, string? domain, string? serverUrl,
        string? trustedServer, CancellationToken cancellation, Uri? website = null)
    {
        var endpoint = NormalizeServer(provider, serverUrl);
        if (RequiresTrust(endpoint) && !string.Equals(trustedServer, endpoint, StringComparison.Ordinal))
            throw new EmailAliasException(AliasProblem.UntrustedServer);

        var key = apiKey.Trim();
        if (!IsKeyValid(key) || (provider == AliasProvider.ForwardEmail && key.Contains(':')))
            throw new EmailAliasException(AliasProblem.InvalidKey);
        var addressDomain = RequiresDomain(provider) ? NormalizeDomain(domain) : "";
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        deadline.CancelAfter(TimeSpan.FromSeconds(20));
        var token = deadline.Token;
        try
        {
            var origin = website is { IsAbsoluteUri: true, UserInfo.Length: 0, Scheme: "http" or "https" }
                ? website.GetLeftPart(UriPartial.Authority) : null;
            var site = origin is null ? null : website!.IdnHost;
            var description = site is null ? "Generated by Bytewarden." : $"Website: {site}. Generated by Bytewarden.";
            var alias = provider switch
            {
                AliasProvider.SimpleLogin => (await RequestAsync(HttpMethod.Post, endpoint + "/api/alias/random/new"
                    + (site is null ? "" : "?hostname=" + Uri.EscapeDataString(site)), provider,
                    key, new JsonObject { ["note"] = description }, token).ConfigureAwait(false)).Text("alias"),
                AliasProvider.AddyIo => (await RequestAsync(HttpMethod.Post, endpoint + "/api/v1/aliases", provider,
                    key, new JsonObject { ["domain"] = addressDomain, ["description"] = Limit(description, 200) }, token).ConfigureAwait(false))
                    .Object("data").Text("email"),
                AliasProvider.FirefoxRelay => (await RequestAsync(HttpMethod.Post, endpoint + "/api/v1/relayaddresses/", provider,
                    key, RelayBody(site, origin), token).ConfigureAwait(false)).Text("full_address"),
                AliasProvider.Fastmail => await CreateFastmailAsync(endpoint, key, site, origin, token).ConfigureAwait(false),
                AliasProvider.ForwardEmail => ForwardEmailAddress(await RequestAsync(HttpMethod.Post,
                    endpoint + $"/v1/domains/{Uri.EscapeDataString(addressDomain)}/aliases", provider, key,
                    new JsonObject { ["description"] = description, ["labels"] = site }, token).ConfigureAwait(false), addressDomain),
                AliasProvider.DuckDuckGo => WithDomain((await RequestAsync(HttpMethod.Post, endpoint + "/api/email/addresses", provider,
                    key, null, token).ConfigureAwait(false)).Text("address"), "duck.com"),
                _ => throw new EmailAliasException(AliasProblem.InvalidServer),
            };
            cancellation.ThrowIfCancellationRequested();
            if (alias is not { Length: > 0 and <= 254 } || !alias.Contains('@') || alias.Any(char.IsWhiteSpace)
                || !AccountProfile.IsEmailValid(alias))
                throw new EmailAliasException(AliasProblem.InvalidResponse);
            return alias;
        }
        catch (Exception error) when (error is HttpRequestException or IOException
            || error is OperationCanceledException && !cancellation.IsCancellationRequested)
        { throw new EmailAliasException(AliasProblem.Unavailable); }
        catch (JsonException) { throw new EmailAliasException(AliasProblem.InvalidResponse); }
    }

    private static string? WithDomain(string? name, string domain) =>
        name is { Length: > 0 } && !name.Contains('@') ? name + "@" + domain : null;

    private static string? ForwardEmailAddress(JsonElement response, string domain) =>
        WithDomain(response.Text("name"), response.Object("domain").Text("name") ?? domain);

    private static string Limit(string value, int length) => value.Length <= length ? value : value[..length];

    private static JsonObject RelayBody(string? site, string? origin)
    {
        var body = new JsonObject { ["enabled"] = true,
            ["description"] = site is null ? "Generated by Bytewarden." : Limit(site + " - Generated by Bytewarden.", 64) };
        if (origin is not null) body["generated_for"] = Limit(origin, 255);
        return body;
    }

    private async Task<string?> CreateFastmailAsync(string endpoint, string key, string? site, string? origin, CancellationToken cancellation)
    {
        var session = await RequestAsync(HttpMethod.Get, endpoint + "/jmap/session", AliasProvider.Fastmail,
            key, null, cancellation).ConfigureAwait(false);
        var account = session.Object("primaryAccounts").Text(FastmailCapability);
        if (string.IsNullOrWhiteSpace(account)) throw new EmailAliasException(AliasProblem.Denied);
        var create = new JsonObject
        {
            ["accountId"] = account,
            ["create"] = new JsonObject
            {
                ["new-masked-email"] = new JsonObject
                {
                    ["state"] = "enabled", ["description"] = site ?? "", ["forDomain"] = origin, ["emailPrefix"] = "",
                },
            },
        };
        var body = new JsonObject
        {
            ["using"] = new JsonArray(FastmailCapability, "urn:ietf:params:jmap:core"),
            ["methodCalls"] = new JsonArray((JsonNode)new JsonArray("MaskedEmail/set", create, "0")),
        };
        var response = await RequestAsync(HttpMethod.Post, endpoint + "/jmap/api/", AliasProvider.Fastmail,
            key, body, cancellation).ConfigureAwait(false);
        var result = response.Array("methodResponses").FirstOrDefault();
        if (result.ValueKind != JsonValueKind.Array || result.GetArrayLength() != 3
            || result[0].ValueKind != JsonValueKind.String || result[2].ValueKind != JsonValueKind.String || result[2].GetString() != "0")
            throw new EmailAliasException(AliasProblem.InvalidResponse);
        if (result[0].GetString() == "error" || result[1].Object("notCreated").Object("new-masked-email").ValueKind == JsonValueKind.Object)
            throw new EmailAliasException(AliasProblem.Denied);
        return result[0].GetString() == "MaskedEmail/set"
            ? result[1].Object("created").Object("new-masked-email").Text("email") : null;
    }

    private async Task<JsonElement> RequestAsync(HttpMethod method, string url, AliasProvider provider, string key,
        JsonObject? body, CancellationToken cancellation)
    {
        using var request = new HttpRequestMessage(method, url);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        if (provider == AliasProvider.SimpleLogin) request.Headers.Add("Authentication", key);
        else if (provider == AliasProvider.ForwardEmail)
        {
            var bytes = Encoding.ASCII.GetBytes(key + ":");
            try { request.Headers.Authorization = new AuthenticationHeaderValue("Basic", Convert.ToBase64String(bytes)); }
            finally { CryptographicOperations.ZeroMemory(bytes); }
        }
        else request.Headers.Authorization = new AuthenticationHeaderValue(provider == AliasProvider.FirefoxRelay ? "Token" : "Bearer", key);
        if (provider == AliasProvider.AddyIo) request.Headers.Add("X-Requested-With", "XMLHttpRequest");
        if (body is not null) request.Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json");
        else if (method == HttpMethod.Post)
        {
            request.Content = new ByteArrayContent([]);
            request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        }

        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellation).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode) throw new EmailAliasException(response.StatusCode switch
        {
            HttpStatusCode.Unauthorized => AliasProblem.InvalidKey,
            HttpStatusCode.Forbidden => AliasProblem.Denied,
            HttpStatusCode.TooManyRequests => AliasProblem.RateLimited,
            _ => AliasProblem.Unavailable,
        });

        // Bound small API responses and keep the deadline active through body reads.
        const int maxResponse = 256 * 1024;
        await response.Content.LoadIntoBufferAsync(maxResponse, cancellation).ConfigureAwait(false);
        using var stream = await response.Content.ReadAsStreamAsync(cancellation).ConfigureAwait(false);
        using var document = await JsonDocument.ParseAsync(stream, cancellationToken: cancellation).ConfigureAwait(false);
        return document.RootElement.Clone();
    }
}
