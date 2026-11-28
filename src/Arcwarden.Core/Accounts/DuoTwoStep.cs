using System.Buffers.Text;
using System.Text.Json;

namespace Arcwarden.Core;

internal sealed class DuoTwoStep
{
    private const int MaxUrlLength = 16 * 1024;
    private const string Connector = "duo-redirect-connector.html";
    private readonly Uri _callback;
    private readonly IReadOnlyDictionary<string, string> _callbackQuery;
    private readonly string _state;
    private readonly long _expires;

    private DuoTwoStep(Uri authorizationUrl, Uri callback, Dictionary<string, string> callbackQuery, string state, long expires)
    {
        AuthorizationUrl = authorizationUrl;
        _callback = callback;
        _callbackQuery = callbackQuery;
        _state = state;
        _expires = expires;
    }

    public Uri AuthorizationUrl { get; }
    public bool Expired => DateTimeOffset.UtcNow.ToUnixTimeSeconds() >= _expires;

    public static bool IsDuo(TwoFactorMethod? method) => method is TwoFactorMethod.Duo or TwoFactorMethod.OrganizationDuo;

    internal static DuoTwoStep? Parse(AccountProfile account, string? authUrl)
    {
        if (!ReadHttps(authUrl, out var authorization) || authorization.Port != 443
            || !authorization.IdnHost.StartsWith("api-", StringComparison.Ordinal)
            || !(authorization.IdnHost.EndsWith(".duosecurity.com", StringComparison.Ordinal)
                 || authorization.IdnHost.EndsWith(".duofederal.com", StringComparison.Ordinal))
            || authorization.AbsolutePath != "/oauth/v1/authorize"
            || !TryQuery(authorization, out var query) || query.GetValueOrDefault("response_type") != "code"
            || query.GetValueOrDefault("request") is not { } jwt)
            return null;

        // Duo verifies the signature. The request came over the account server's TLS connection.
        // Reading these claims binds navigation to the callback and state for this attempt.
        var segments = jwt.Split('.');
        if (segments.Length != 3 || segments.Any(segment => segment.Length == 0)) return null;
        try
        {
            using var document = JsonDocument.Parse(Base64Url.DecodeFromChars(segments[1]),
                new JsonDocumentOptions { AllowDuplicateProperties = false, MaxDepth = 8 });
            var claims = document.RootElement;
            if (claims.ValueKind != JsonValueKind.Object
                || !ReadHttps(claims.Text("redirect_uri"), out var callback)
                || !ReadHttps(account.Endpoints?.WebVault ?? account.ServerUrl, out var vault)
                || !MatchesTarget(callback, new Uri(vault.AbsoluteUri.TrimEnd('/') + "/" + Connector))
                || !TryQuery(callback, out var callbackQuery)
                || !callbackQuery.ContainsKey("client")
                || callbackQuery.Keys.Any(key => key is "state" or "code" or "duo_code" or "error")
                || (query.TryGetValue("redirect_uri", out var overrideUri) && overrideUri != claims.Text("redirect_uri"))
                || !claims.TryGetProperty("exp", out var expiration) || expiration.ValueKind != JsonValueKind.Number
                || !expiration.TryGetInt64(out var expires))
                return null;
            var state = query.GetValueOrDefault("state") ?? claims.Text("state");
            return ValidToken(state) ? new(authorization, callback, callbackQuery, state!, expires) : null;
        }
        catch (Exception error) when (error is JsonException or FormatException) { return null; }
    }

    internal bool IsProviderPage(string address) => ReadHttps(address, out var uri) && SameOrigin(uri, AuthorizationUrl);

    internal VerificationCode? Complete(string address, TwoFactorMethod method)
    {
        if (!IsDuo(method) || Expired || !ReadHttps(address, out var uri) || !MatchesTarget(uri, _callback)
            || !TryQuery(uri, out var query) || query.ContainsKey("error")
            || _callbackQuery.Any(pair => query.GetValueOrDefault(pair.Key) != pair.Value)
            || query.GetValueOrDefault("state") != _state)
            return null;

        var code = query.GetValueOrDefault("code");
        var duoCode = query.GetValueOrDefault("duo_code");
        if ((code is null) == (duoCode is null) || !ValidToken(code ?? duoCode)) return null;
        return new($"{code ?? duoCode}|{_state}", (int)method);
    }

    private static bool ValidToken(string? token) => token is { Length: > 0 and <= 4096 }
        && token.All(c => c is >= '!' and <= '~' && c != '|');

    private static bool ReadHttps(string? text, out Uri uri)
    {
        uri = null!;
        if (text is not { Length: > 0 and <= MaxUrlLength } || text.Any(char.IsControl)
            || !Uri.TryCreate(text, UriKind.Absolute, out var parsed)
            || parsed.Scheme != Uri.UriSchemeHttps || parsed.Host.Length == 0
            || parsed.UserInfo.Length != 0 || parsed.Fragment.Length != 0)
            return false;
        uri = parsed;
        return true;
    }

    private static bool MatchesTarget(Uri uri, Uri expected) => SameOrigin(uri, expected) && uri.AbsolutePath == expected.AbsolutePath;

    private static bool SameOrigin(Uri uri, Uri expected) => uri.Port == expected.Port && uri.IdnHost == expected.IdnHost;

    private static bool TryQuery(Uri uri, out Dictionary<string, string> values)
    {
        values = new(StringComparer.Ordinal);
        foreach (var pair in uri.Query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var equals = pair.IndexOf('=');
            if (equals <= 0 || !values.TryAdd(Uri.UnescapeDataString(pair[..equals].Replace('+', ' ')),
                    Uri.UnescapeDataString(pair[(equals + 1)..].Replace('+', ' '))))
                return false;
        }
        return true;
    }
}
