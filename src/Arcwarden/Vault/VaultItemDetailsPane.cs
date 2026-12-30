using System.Security.Cryptography;
using Arcwarden.Core;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Reactor.Hooks;
using Microsoft.UI.Reactor.Hosting;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using static Arcwarden.UiStyle;
using static Microsoft.UI.Reactor.Factories;

namespace Arcwarden;

internal sealed partial class VaultWindow
{
    private sealed record VaultItemDetailsProps(UiText Text, VaultItem Item, VaultItems Vault, VaultSession Session, AccountProfile Account,
        bool Busy, Action<string> Copy, Action<string, InfoBarSeverity> Notify, Action? Close, Action Edit, Action CloneItem,
        Action Delete, Action History, Action Authorize, Action? Share, Action<VaultMutation> Mutate, ElementTheme Theme,
        Action? PopOut = null);

    private sealed class VaultItemDetailsPane : Component<VaultItemDetailsProps>
    {
        public override Element Render()
        {
            var t = Props.Text;
            var item = Props.Item;
            var vault = Props.Vault;
            var (totpQr, setTotpQr) = UseState<string?>(null);
            UseEffect(() => setTotpQr(null), item.Id, item.Modified);
            var folder = vault.Folders.FirstOrDefault(value => value.Id == item.FolderId)?.Name;
            VaultItemDetails? data = null;
            if (item.CanRead)
            {
                try { data = Props.Session.ReadItemDetails(item.Id); }
                catch (Exception error) when (error is BitwardenException or CryptographicException or FormatException) { }
            }

            var copyLabel = t.Get("Common.Copy");
            Element CopyValue(string value) => ActionGlyph(copyLabel, AppIcons.Copy, () => Props.Copy(value));
            Element SecretField(string label, string field, int index = -1) => !item.CanReadSensitive
                ? DetailField(label, "••••••••", null)
                : new ComponentElement(typeof(DetailSecretField), new DetailSecretProps(t, label,
                    () => Props.Session.ReadItemSecret(item.Id, item.Modified, field, index),
                    Props.Copy, Props.Notify)).WithKey($"{item.Id:N}:{item.Modified:O}:{field}:{index}");

            var itemFields = data?.Fields
                .Where(field => field.Key is not ("name" or "notes" or "totp") && field.Value.Length > 0)
                .Select(field =>
                {
                    var label = VaultEditor.FieldLabel(t, field.Key);
                    var display = VaultEditor.DisplayField(t, field.Key, field.Value);
                    if (field.Key == "password" && item.Type == 1 && item.CanReadSensitive && Props.Session.CanCheckLoginPassword(item.Id))
                    {
                        return (Element)new ComponentElement(typeof(LoginPasswordDetailField), new LoginPasswordDetailProps(
                            t, label, Props.Session, item.Id, Props.Session.Revision,
                            Props.Account.CheckPasswordExposureAutomatically,
                            () => Props.Session.ReadItemSecret(item.Id, item.Modified, field.Key, -1),
                            Props.Copy, Props.Notify)).WithKey($"{item.Id:N}:{item.Modified:O}:password");
                    }
                    return VaultSession.IsSensitiveField(field.Key) ? SecretField(label, field.Key)
                        : DetailField(label, display, CopyValue(display));
                }).ToArray() ?? [];
            var websites = data?.Websites.Where(website => website.Address.Length > 0).Select(website =>
            {
                var uri = WebsiteUri(website.Address);
                var row = DetailField(t.Get("Vault.Website"), website.Address,
                    HStack(2, uri is null ? null : ActionGlyph(t.Get("Vault.OpenWebsite"), AppIcons.OpenExternal, () => OpenWebsite(uri)),
                        CopyValue(website.Address)));
                if (item.Type != 1 || !VaultSession.IsUnsecuredWebsite(website.Address, website.Match)) return row;
                return VStack(4, row,
                    Grid(columns: [GridSize.Auto, GridSize.Star()], rows: [GridSize.Auto],
                        Caption(AppIcons.Warning).Set(tb =>
                        {
                            tb.FontFamily = new Microsoft.UI.Xaml.Media.FontFamily(WindowsIcons.Family);
                            tb.FontSize = 12;
                        }).Foreground(Theme.Ref("SystemFillColorCautionBrush")).VAlign(VerticalAlignment.Center).Grid(row: 0, column: 0),
                        Caption(t.Get("Vault.UnsecuredWebsiteWarning")).Foreground(Theme.Ref("SystemFillColorCautionBrush"))
                            .TextWrapping().Grid(row: 0, column: 1)) with { ColumnSpacing = 6 });
            }).ToArray() ?? [];
            var customFields = data?.CustomFields.Select(field =>
            {
                var name = field.Name.Length == 0 ? t.Get("Vault.UnnamedField") : field.Name;
                return field.Type switch
                {
                    VaultFieldType.Hidden => field.Value.Length == 0 ? DetailField(name, "", null)
                        : SecretField(name, "", field.SourceIndex),
                    VaultFieldType.Boolean => DetailField(name, field.Value.Equals("true", StringComparison.OrdinalIgnoreCase)
                        ? t.Get("Common.Yes") : t.Get("Common.No"), null),
                    VaultFieldType.Linked => DetailField(name, VaultEditor.LinkedFields(item.Type)
                        .FirstOrDefault(link => link.Id == field.LinkedId).Field is { } linked
                            ? VaultEditor.FieldLabel(t, linked) : t.Get("Vault.LinkedField"), null),
                    VaultFieldType.Text => DetailField(name, field.Value, CopyValue(field.Value)),
                    _ => DetailField(name, t.Get("Vault.UnknownFieldType"), null),
                };
            }).ToArray() ?? [];
            var notes = data?.Fields.GetValueOrDefault("notes");
            var metadataLines = new List<Element>(3);
            if (item.Modified is { } updatedAt)
                metadataLines.Add(Caption(t.Format("Vault.ItemUpdatedAt", updatedAt.ToLocalTime().ToString("g"))).Foreground(Theme.SecondaryText));
            if (item.Created is { } createdAt)
                metadataLines.Add(Caption(t.Format("Vault.ItemCreatedAt", createdAt.ToLocalTime().ToString("g"))).Foreground(Theme.SecondaryText));
            if (item.Type == 1 && data?.PasswordUpdated is { } passwordUpdatedAt)
                metadataLines.Add(Caption(t.Format("Vault.PasswordUpdatedAt", passwordUpdatedAt.ToLocalTime().ToString("g"))).Foreground(Theme.SecondaryText));
            var historyLabel = data?.PasswordHistoryCount is > 0 and var historyCount
                ? t.Format("Vault.PasswordHistoryCount", historyCount)
                : t.Get("Vault.PasswordHistory");
            var details = VStack(12,
                Surface(Grid(columns: [GridSize.Auto, GridSize.Star()], rows: [GridSize.Auto],
                    IconFor(Props.Account, item, 44).VAlign(VerticalAlignment.Center).Grid(row: 0, column: 0),
                    VStack(5, BodyStrong(item.Name).TextWrapping(),
                        Description(item.OrganizationName ?? folder ?? ItemType(t, item.Type)))
                        .VAlign(VerticalAlignment.Center).Grid(row: 0, column: 1)) with { ColumnSpacing = 12 }),
                item.OrganizationId is null ? null : Description(t.Get("Vault.OrganizationVault") + " · "
                    + (item.Editable ? t.Get("Vault.CanEdit") : t.Get("Vault.ReadOnly"))),
                item.CanReadSensitive ? null : Description(t.Get("Vault.SensitiveFieldsHidden")),
                item.RequiresMasterPassword && Props.Session.RequiresItemAuthorization((Guid[])[item.Id])
                    ? IconButton(t.Get("ItemAuthorization.VerifyMasterPassword"), AppIcons.Lock, Props.Authorize).AccentButton()
                    : item.CanRead && data is null ? Description(t.Get("Vault.CouldNotReadItemContents")) : null,
                itemFields.Length == 0 ? null : Surface(VStack(12,
                    Caption(item.Type == 1 ? t.Get("Vault.LoginCredentials") : ItemKind(t, item.Type)).Foreground(Theme.SecondaryText),
                    VStack(12, itemFields))),
                item.HasTotp ? VerificationCodeCard(t, Props.Session, item, Props.Copy, showQr: item.CanReadSensitive ? () =>
                {
                    try
                    {
                        if (Props.Session.ReadTotpUri(item.Id) is { } uri) setTotpQr(uri);
                        else Props.Notify(t.Get("Vault.VerificationCodeIsUnavailable"), InfoBarSeverity.Error);
                    }
                    catch (Exception error) when (error is BitwardenException or CryptographicException or FormatException)
                    {
                        Props.Notify(t.Get("Vault.VerificationCodeIsUnavailable"), InfoBarSeverity.Error);
                    }
                } : null) : null,
                websites.Length == 0 ? null : Surface(VStack(12, websites)),
                data?.Passkeys is not { Count: > 0 } passkeys ? null : Surface(VStack(8,
                    Caption(t.Get("Vault.Passkeys")).Foreground(Theme.SecondaryText),
                    VStack(8, passkeys.Select(passkey => DetailField(passkey.RelyingParty, passkey.UserName, null)
                        .WithKey(passkey.SourceIndex.ToString())).ToArray()))),
                string.IsNullOrEmpty(notes) ? null : Surface(DetailField(t.Get("Common.Notes"), notes, CopyValue(notes))),
                customFields.Length == 0 ? null : Surface(VStack(12,
                    Caption(t.Get("Vault.CustomFields")).Foreground(Theme.SecondaryText), VStack(12, customFields))),
                item.HasPasswordHistory ? IconButton(historyLabel, AppIcons.History, Props.History) : null,
                metadataLines.Count == 0 ? null : VStack(3, metadataLines.ToArray()).Margin(2, 4, 2, 0));
            var pane = ItemPane(t.Format("Vault.ViewItem", t.InSentence(ItemKind(t, item.Type))), details,
                HStack(4,
                    !item.IsDeleted && item.CanFavorite
                        ? ActionGlyph(item.Favorite ? t.Get("Vault.RemoveFromFavorites") : t.Get("Editor.Favorite"),
                            item.Favorite ? AppIcons.StarOff : AppIcons.Star, () => Props.Mutate(VaultMutation.Favorite))
                            .Foreground(item.Favorite ? Theme.Ref("AccentTextFillColorPrimaryBrush") : Theme.Ref("TextFillColorPrimaryBrush"))
                            .IsEnabled(!Props.Busy)
                        : null,
                    item.CanShare && Props.Share is not null ? ActionGlyph(t.Get("Sharing.ShareViaLink"), AppIcons.Share, Props.Share)
                        .IsEnabled(!Props.Busy) : null,
                    Props.PopOut is not null ? ActionGlyph(t.Get("Window.OpenInNewWindow"), AppIcons.PopoutWindow, Props.PopOut)
                        .IsEnabled(!Props.Busy) : null,
                    Props.Close is not null ? ActionGlyph(t.Get("Vault.CloseDetails"), AppIcons.Dismiss, Props.Close) : null),
                !item.CanModify && !item.CanRead ? null : Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                    item.Editable ? IconButton(t.Get("Common.Edit"), AppIcons.Edit, Props.Edit)
                        .AccentButton().IsEnabled(!Props.Busy).HAlign(HorizontalAlignment.Left).Grid(row: 0, column: 0) : null,
                    HStack(8,
                        !item.IsDeleted && item.CanClone ? ActionGlyph(t.Get("Vault.Clone"), AppIcons.Copy, Props.CloneItem).IsEnabled(!Props.Busy) : null,
                        item.IsDeleted
                            ? item.CanRestore ? ActionGlyph(t.Get("Vault.Restore"), AppIcons.Restore, () => Props.Mutate(VaultMutation.Restore)).IsEnabled(!Props.Busy) : null
                            : item.CanArchive ? ActionGlyph(item.IsArchived ? t.Get("Vault.Unarchive") : t.Get("Settings.Archive"), AppIcons.Archive,
                                () => Props.Mutate(item.IsArchived ? VaultMutation.Unarchive : VaultMutation.Archive)).IsEnabled(!Props.Busy) : null,
                        item.CanDelete ? DeleteButton(t, Props.Delete, !Props.Busy, iconOnly: true, permanent: item.IsDeleted) : null)
                        .Grid(row: 0, column: 1)));
            return totpQr is null ? pane : Grid(columns: [GridSize.Star()], rows: [GridSize.Star()],
                pane,
                QrCodeDialog.Create(t, t.Get("QrCode.TotpTitle"), item.Name, t.Get("QrCode.TotpHint"),
                    totpQr, t.Get("QrCode.CopySetupUri"), Props.Copy, Props.Theme, () => setTotpQr(null),
                    canShow: () => Props.Session.IsUnlocked));
        }
    }

    private sealed record DetailSecretProps(UiText Text, string Label, Func<string?> Read, Action<string> Copy,
        Action<string, InfoBarSeverity> Notify);

    private sealed class DetailSecretField : Component<DetailSecretProps>
    {
        public override Element Render()
        {
            var (revealed, setRevealed) = UseState<string?>(null);
            var t = Props.Text;

            string? Read()
            {
                try
                {
                    if (Props.Read() is { } value) return value;
                }
                catch (Exception error) when (error is BitwardenException or CryptographicException or FormatException) { }
                Props.Notify(t.Get("Vault.CouldNotReadThisField"), InfoBarSeverity.Error);
                return null;
            }

            return DetailField(Props.Label, revealed ?? SecretMask, HStack(2,
                SecretVisibility(t, revealed is not null, () => setRevealed(revealed is null ? Read() : null)),
                ActionGlyph(t.Get("Common.Copy"), AppIcons.Copy, () =>
                {
                    if (Read() is { } value) Props.Copy(value);
                })));
        }
    }

    private static Element IconFor(AccountProfile account, VaultItem item, double size)
    {
        var uri = item.Type == 1 && !item.IsDeleted && item.CanLoadWebsiteIcon ? WebsiteIconUri(account, item.Website) : null;
        return uri is null ? Tile(ItemGlyph(item.Type), size) :
            new XamlHostElement(() => new WebsiteIconView(uri, size)).WithKey(uri).AccessibilityHidden();
    }

    private static Element DetailField(string label, string value, Element? actions) =>
        Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
            VStack(4, Caption(label).Foreground(Theme.SecondaryText), Body(value).TextWrapping()).Grid(row: 0, column: 0),
            actions?.VAlign(VerticalAlignment.Center).Grid(row: 0, column: 1));

}
