using System.Net.Mail;

namespace Bytewarden.Core;

public enum AccountServer { UnitedStates, Europe, SelfHosted }

public sealed record AccountProfile(Guid Id, string Email, AccountServer Server, string ServerUrl)
{
    public string? DisplayName { get; init; }
    public Guid? AvatarId { get; init; }
    public bool WindowsHelloEnabled { get; init; }
    public string? ProtectedPinVerifier { get; init; }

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
        && IsEmailValid(Email) && GetServerUrl(Server, ServerUrl) == ServerUrl;

    public bool Matches(string email, string url) =>
        Email.Equals(email, StringComparison.OrdinalIgnoreCase) && ServerUrl == url;
}
