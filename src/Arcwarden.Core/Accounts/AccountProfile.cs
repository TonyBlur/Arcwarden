using System.Net.Mail;

namespace Arcwarden.Core;

public enum AccountServer { UnitedStates, Europe, SelfHosted }

public sealed record ServerOverrides(string? WebVault = null, string? Api = null, string? Identity = null, string? Icons = null,
    string? Notifications = null)
{
    public bool TryNormalize(out ServerOverrides? normalized)
    {
        normalized = null;
        if (!Normalize(WebVault, out var web) || !Normalize(Api, out var api) ||
            !Normalize(Identity, out var identity) || !Normalize(Icons, out var icons) ||
            !Normalize(Notifications, out var notifications)) return false;
        if (web is not null || api is not null || identity is not null || icons is not null || notifications is not null)
            normalized = new(web, api, identity, icons, notifications);
        return true;

        static bool Normalize(string? input, out string? value)
        {
            value = string.IsNullOrWhiteSpace(input) ? null : AccountProfile.GetServerUrl(AccountServer.SelfHosted, input);
            return string.IsNullOrWhiteSpace(input) || value is not null;
        }
    }
}

public sealed record AccountProfile(Guid Id, string Email, AccountServer Server, string ServerUrl)
{
    public Guid? UserId { get; init; }
    public string? DisplayName { get; init; }
    public Guid? AvatarId { get; init; }
    public bool WindowsHelloEnabled { get; init; }
    public bool UnlockWithHelloOnRestart { get; init; }
    public SessionTimeoutSettings? SessionTimeout { get; init; }
    public const int DefaultClipboardClearSeconds = 300;
    public int ClipboardClearSeconds { get; init; } = DefaultClipboardClearSeconds;
    public bool MinimizeOnCopy { get; init; }
    public bool CheckPasswordExposureAutomatically { get; init; }
    public int DefaultUriMatch { get; init; }
    public string? ProtectedPinVerifier { get; init; }
    public bool RequireOnlineSignIn { get; init; }
    public ServerOverrides? Endpoints { get; init; }
    public ulong MinimumSecurityVersion { get; init; }

    public static string? GetServerUrl(AccountServer server, string selfHosted) => server switch
    {
        AccountServer.UnitedStates => "https://vault.bitwarden.com",
        AccountServer.Europe => "https://vault.bitwarden.eu",
        AccountServer.SelfHosted when Uri.TryCreate(selfHosted.Trim(), UriKind.Absolute, out var url)
            && url.Scheme == Uri.UriSchemeHttps && url.Host.Length > 0
            && url.UserInfo.Length == 0 && url.Query.Length == 0 && url.Fragment.Length == 0
            => url.AbsoluteUri.TrimEnd('/'),
        _ => null,
    };

    public static bool IsEmailValid(string email)
    {
        var trimmed = email.Trim();
        return MailAddress.TryCreate(trimmed, out var address) && address.Address == trimmed;
    }

    public bool IsValid() => Id != Guid.Empty && !string.IsNullOrEmpty(Email) && !string.IsNullOrEmpty(ServerUrl)
        && IsEmailValid(Email) && GetServerUrl(Server, ServerUrl) == ServerUrl
        && (Endpoints is null || (Server == AccountServer.SelfHosted && Endpoints.TryNormalize(out var normalized) && Endpoints == normalized));

    public bool Matches(string email, string url) =>
        Email.Equals(email, StringComparison.OrdinalIgnoreCase) && ServerUrl == url;
}
