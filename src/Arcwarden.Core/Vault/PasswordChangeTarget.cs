namespace Arcwarden.Core;

internal sealed record PasswordChangeTarget(Uri Home, Uri Change)
{
    internal static PasswordChangeTarget[] FromWebsites(IReadOnlyList<VaultWebsite> sites)
    {
        var targets = new Dictionary<Uri, PasswordChangeTarget>();
        foreach (var site in sites)
        {
            if (site.Match is 4 or 5) continue;
            if (!Uri.TryCreate(site.Address.Trim(), UriKind.Absolute, out var address) || address.UserInfo.Length != 0
                || address.Host.Length == 0 || (address.Scheme != Uri.UriSchemeHttps && (address.Scheme != Uri.UriSchemeHttp || !address.IsLoopback)))
                continue;
            Uri home;
            try { home = new UriBuilder(address.Scheme, address.IdnHost, address.Port, "/").Uri; }
            catch (UriFormatException) { continue; }
            targets.TryAdd(home, new(home, new Uri(home, "/.well-known/change-password")));
        }
        return targets.Values.ToArray();
    }
}
