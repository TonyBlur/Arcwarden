using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Arcwarden.Core;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Reactor.Hooks;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.VisualBasic.FileIO;
using Microsoft.Windows.Storage.Pickers;
using static Arcwarden.UiStyle;
using static Microsoft.UI.Reactor.Factories;

namespace Arcwarden;

internal sealed partial class VaultWindow
{
    private sealed record TransferProps(UiText Text, VaultSession Session, bool IsExport,
        Action<string, InfoBarSeverity> Notify, Action Changed, VaultItems Vault, PageScrollPosition ScrollPosition);

    private sealed class TransferPage : Component<TransferProps>
    {
        public override Element Render()
        {
            var t = Props.Text;
            var window = UseWindow();
            var (importFile, setImportFile) = UseState<string?>(null);
            var (keyFile, setKeyFile) = UseState<string?>(null);
            var (destinationFolder, setDestinationFolder) = UseState<Guid?>(null);
            var (destinationOrganization, setDestinationOrganization) = UseState<Guid?>(null);
            var (destinationCollection, setDestinationCollection) = UseState<Guid?>(null);
            var (importFormat, setImportFormat) = UseState(VaultImportFormat.BitwardenJson);
            var (export, setExport) = UseState((Organization: (Guid?)null, Format: VaultExportFormat.PasswordProtectedJson));
            var (exportOrganization, exportFormat) = export;
            var (pasteMode, setPasteMode) = UseState(false);
            var (hasPaste, setHasPaste) = UseState(false);
            var (busy, setBusy) = UseState(false);
            var pastedData = this.UseElementRef<TextBox>();
            var importPassword = this.UseElementRef<PasswordBox>();
            var masterPassword = this.UseElementRef<PasswordBox>();
            var backupPassword = this.UseElementRef<PasswordBox>();
            var confirmPassword = this.UseElementRef<PasswordBox>();
            var passwordExport = exportFormat == VaultExportFormat.PasswordProtectedJson;
            UseEffect(() =>
            {
                if (passwordExport) return;
                if (backupPassword.Current is { } backup) backup.Password = "";
                if (confirmPassword.Current is { } confirm) confirm.Password = "";
            }, passwordExport);
            var importingKeePass = importFormat == VaultImportFormat.KeePassKdbx;
            var usePaste = pasteMode && !importingKeePass;
            var pending = UseRef<CancellationTokenSource?>(null);
            UseEffect(() => () => pending.Current?.Cancel(), []);
            var exportPersonal = exportOrganization is null;
            var canExportPersonal = Props.Session.CanExportPersonalVault;
            var exportOwners = UseMemo(() =>
            {
                var eligible = Props.Vault.Collections.Where(collection => collection.CanExport)
                    .Select(collection => collection.OrganizationId).ToHashSet();
                return Props.Vault.Organizations.Where(org => eligible.Contains(org.Id)).ToArray();
            }, Props.Vault.Collections, Props.Vault.Organizations);
            var exportOwnerIndex = Array.FindIndex(exportOwners, owner => owner.Id == exportOrganization);
            var canExport = Props.IsExport && (exportPersonal ? canExportPersonal : exportOwnerIndex >= 0);
            var personal = destinationOrganization is null;
            var canImportPersonal = Props.Session.CanImportPersonalVault;
            var canImportOrganization = Props.Session.CanImportOrganizationVault;
            var comparer = UseMemo(() => StringComparer.Create(t.Culture, ignoreCase: true), t.Culture);
            var folders = UseMemo(() => Props.Vault.Folders.OrderBy(folder => folder.Name, comparer).ToArray(), Props.Vault.Folders, comparer);
            var managed = UseMemo(() => Props.Vault.Collections.Where(collection => collection.CanManage)
                .OrderBy(collection => collection.Name, comparer).ToArray(), Props.Vault.Collections, comparer);
            var organizations = UseMemo(() => Props.Vault.Organizations
                .Where(org => managed.Any(collection => collection.OrganizationId == org.Id))
                .OrderBy(org => org.Name, comparer).ToArray(), Props.Vault.Organizations, managed, comparer);
            var collections = UseMemo(() => managed.Where(collection => collection.OrganizationId == destinationOrganization).ToArray(),
                managed, destinationOrganization);
            var folderIndex = Array.FindIndex(folders, folder => folder.Id == destinationFolder);
            var targetIndex = destinationFolder is null ? 0 : folderIndex < 0 ? -1 : folderIndex + 1;
            var orgIndex = Array.FindIndex(organizations, org => org.Id == destinationOrganization);
            var collectionIndex = Array.FindIndex(collections, collection => collection.Id == destinationCollection);
            var canImport = !Props.IsExport && (personal ? canImportPersonal && targetIndex >= 0
                : canImportOrganization && orgIndex >= 0 && collectionIndex >= 0);
            (VaultImportFormat Format, string Label, string[] Extensions)[] importFormats =
            [
                (VaultImportFormat.BitwardenJson, "Bitwarden (.json)", [".json"]),
                (VaultImportFormat.BitwardenCsv, "Bitwarden (.csv)", [".csv"]),
                (VaultImportFormat.BrowserCsv, t.Get("Transfer.BrowsersCsv"), [".csv"]),
                (VaultImportFormat.ApplePasswordsCsv, t.Get("Transfer.ApplePasswordsCsv"), [".csv"]),
                (VaultImportFormat.LastPassCsv, "LastPass (.csv)", [".csv"]),
                (VaultImportFormat.KeeperJson, "Keeper (.json)", [".json"]),
                (VaultImportFormat.KeeperCsv, "Keeper (.csv)", [".csv"]),
                (VaultImportFormat.DashlaneCsv, "Dashlane (.csv, .zip)", [".csv", ".zip"]),
                (VaultImportFormat.DashlaneJson, "Dashlane (.json)", [".json"]),
                (VaultImportFormat.EnpassJson, "Enpass (.json)", [".json"]),
                (VaultImportFormat.EnpassCsv, "Enpass (.csv)", [".csv"]),
                (VaultImportFormat.RoboFormCsv, "RoboForm (.csv)", [".csv"]),
                (VaultImportFormat.OnePasswordCsv, "1Password (.csv)", [".csv"]),
                (VaultImportFormat.OnePassword1Pux, "1Password (.1pux, .json, .data)", [".1pux", ".json", ".data"]),
                (VaultImportFormat.KeePassXml, "KeePass 2 (.xml)", [".xml"]),
                (VaultImportFormat.PasswordSafeXml, "Password Safe (.xml)", [".xml"]),
                (VaultImportFormat.KeePassKdbx, "KeePass (.kdbx)", [".kdbx"]),
                (VaultImportFormat.NordPassCsv, "NordPass (.csv)", [".csv"]),
                (VaultImportFormat.ProtonPassJson, "Proton Pass (.json, .zip)", [".json", ".zip"]),
            ];
            var importFormatIndex = Array.FindIndex(importFormats, choice => choice.Format == importFormat);
            string[] organizationFormats = [
                t.Get("Transfer.PasswordProtectedJSON"), t.Get("Transfer.OrganizationRestrictedJSON"),
                t.Get("Transfer.UnencryptedJSON"), t.Get("Transfer.UnencryptedCSV")];
            string[] personalFormats = [
                organizationFormats[0], t.Get("Transfer.AccountRestrictedJSON"), organizationFormats[2], organizationFormats[3],
                t.Get("Transfer.ZIPWithAttachmentsUnencrypted")];
            var exportLabels = exportPersonal ? personalFormats : organizationFormats;

            // Keep each format list mounted so WinUI can retain a valid selection when the source changes.
            ComboBoxElement FormatSelector(string[] labels, bool visible, string key) =>
                Choice(t.Get("Transfer.FileFormat"), labels, visible ? (int)exportFormat : 0,
                    i => { if (visible) setExport((exportOrganization, (VaultExportFormat)i)); })
                    .Header(t.Get("Transfer.FileFormat")).Width(270).IsEnabled(visible && canExport && !busy)
                    .IsVisible(visible).WithKey(key);

            async Task Run(Func<CancellationToken, Task> task)
            {
                if (window is null || pending.Current is not null || !Props.Session.IsUnlocked) return;
                using var request = new CancellationTokenSource();
                pending.Current = request;
                setBusy(true);
                try { await task(request.Token); }
                catch (KeePassCredentialsException)
                {
                    if (!request.IsCancellationRequested)
                        Props.Notify(t.Get("Transfer.KeePassCredentialsFailed"), InfoBarSeverity.Error);
                }
                catch (VaultImportUnconfirmedException)
                {
                    if (!request.IsCancellationRequested)
                        Props.Notify(t.Get("Transfer.ImportResultUnconfirmed"), InfoBarSeverity.Error);
                }
                catch (Exception error) when (error is VaultInputException or BitwardenException or CryptographicException
                    or IOException or UnauthorizedAccessException or HttpRequestException or InvalidOperationException
                    or JsonException or System.Xml.XmlException or FormatException or MalformedLineException or OperationCanceledException
                    or System.Runtime.InteropServices.COMException)
                {
                    if (!request.IsCancellationRequested)
                        Props.Notify(t.Get("Transfer.TransferFailed"),
                            InfoBarSeverity.Error);
                }
                finally
                {
                    pending.Current = null;
                    if (!request.IsCancellationRequested) setBusy(false);
                }
            }

            async Task PickImport(CancellationToken cancellation)
            {
                var picker = new FileOpenPicker(window!.AppWindow.Id);
                foreach (var extension in importFormats[importFormatIndex].Extensions) picker.FileTypeFilter.Add(extension);
                var result = await picker.PickSingleFileAsync();
                if (result is not null && !cancellation.IsCancellationRequested) setImportFile(result.Path);
            }

            async Task PickKeePassKey(CancellationToken cancellation)
            {
                var picker = new FileOpenPicker(window!.AppWindow.Id);
                picker.FileTypeFilter.Add("*");
                var result = await picker.PickSingleFileAsync();
                if (result is not null && !cancellation.IsCancellationRequested) setKeyFile(result.Path);
            }

            async Task Import(CancellationToken cancellation)
            {
                if (!canImport) return;
                byte[]? input = null;
                byte[]? keyInput = null;
                try
                {
                    if (usePaste)
                    {
                        if (pastedData.Current?.Text is not { Length: > 0 } text ||
                            Encoding.UTF8.GetByteCount(text) > VaultSession.MaxTransferBytes) throw new VaultInputException();
                        input = Encoding.UTF8.GetBytes(text);
                    }
                    else
                    {
                        if (importFile is null) return;
                        await using var source = new FileStream(importFile, FileMode.Open, FileAccess.Read, FileShare.Read,
                            65536, FileOptions.Asynchronous | FileOptions.SequentialScan);
                        if (source.Length is <= 0 or > VaultSession.MaxTransferBytes) throw new VaultInputException();
                        input = new byte[(int)source.Length];
                        await source.ReadExactlyAsync(input, cancellation);
                    }
                    if (importingKeePass && keyFile is not null)
                    {
                        await using var source = new FileStream(keyFile, FileMode.Open, FileAccess.Read, FileShare.Read,
                            65536, FileOptions.Asynchronous | FileOptions.SequentialScan);
                        if (source.Length is <= 0 or > VaultSession.MaxKeePassKeyFileBytes) throw new VaultInputException();
                        keyInput = new byte[(int)source.Length];
                        await source.ReadExactlyAsync(keyInput, cancellation);
                    }
                    var password = importPassword.Current?.Password;
                    if (importPassword.Current is { } passwordBox) passwordBox.Password = "";
                    var count = await Task.Run(() =>
                    {
                        if (importingKeePass)
                        {
                            var keePassPassword = string.IsNullOrEmpty(password) ? null : password;
                            return destinationOrganization is { } owner && destinationCollection is { } collection
                                ? Props.Session.ImportOrganizationKeePassDatabaseAsync(input, keePassPassword, keyInput, owner, collection, cancellation)
                                : Props.Session.ImportKeePassDatabaseAsync(input, keePassPassword, keyInput, destinationFolder, cancellation);
                        }
                        return destinationOrganization is { } org && destinationCollection is { } target
                            ? Props.Session.ImportOrganizationBackupAsync(input, importFormat, password, org, target, cancellation)
                            : Props.Session.ImportBackupAsync(input, importFormat, password, destinationFolder, cancellation);
                    }, cancellation);
                    if (cancellation.IsCancellationRequested) return;
                    setImportFile(null);
                    if (pastedData.Current is { } sourceBox) sourceBox.Text = "";
                    setKeyFile(null);
                    try { await Props.Session.SyncAsync(cancellation); }
                    catch (Exception error) when (error is BitwardenException or HttpRequestException)
                    {
                        if (!cancellation.IsCancellationRequested)
                            Props.Notify(t.Format("Transfer.ImportedNeedsSync", count),
                                InfoBarSeverity.Informational);
                        return;
                    }
                    if (!cancellation.IsCancellationRequested)
                    {
                        Props.Changed();
                        Props.Notify(t.Format("Transfer.Imported", count), InfoBarSeverity.Success);
                    }
                }
                finally
                {
                    if (input is not null) CryptographicOperations.ZeroMemory(input);
                    if (keyInput is not null) CryptographicOperations.ZeroMemory(keyInput);
                }
            }

            async Task Export(CancellationToken cancellation)
            {
                if (!canExport || (!exportPersonal && exportFormat == VaultExportFormat.Zip)) return;
                var master = masterPassword.Current?.Password ?? "";
                var password = backupPassword.Current?.Password ?? "";
                var protectedByPassword = passwordExport;
                if (master.Length == 0 || (protectedByPassword && (password.Length < 12 || password != confirmPassword.Current?.Password)))
                {
                    Props.Notify(protectedByPassword
                            ? t.Get("Transfer.BackupPasswordRequired")
                            : t.Get("Transfer.EnterTheMasterPassword"),
                        InfoBarSeverity.Error);
                    return;
                }
                if (exportPersonal && !await Props.Session.VerifyMasterPasswordAsync(master, cancellation))
                {
                    Props.Notify(t.Get("Transfer.TheMasterPasswordCouldNotBeVerified"), InfoBarSeverity.Error);
                    return;
                }
                if (masterPassword.Current is { } masterBox) masterBox.Password = "";
                var ext = exportFormat switch { VaultExportFormat.Csv => ".csv", VaultExportFormat.Zip => ".zip", _ => ".json" };
                var picker = new FileSavePicker(window!.AppWindow.Id)
                    { SuggestedFileName = exportPersonal ? "arcwarden-vault" : "arcwarden-organization" };
                picker.FileTypeChoices.Add(exportLabels[(int)exportFormat], [ext]);
                var destination = await picker.PickSaveFileAsync();
                if (destination is null || cancellation.IsCancellationRequested) return;
                var temp = $"{destination.Path}.{Guid.NewGuid():N}.tmp";
                try
                {
                    await using (var output = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None,
                        65536, FileOptions.Asynchronous))
                        await Task.Run(() => exportOrganization is { } owner
                            ? Props.Session.ExportOrganizationVaultAsync(owner, exportFormat, master, protectedByPassword ? password : null, output, cancellation)
                            : Props.Session.ExportVaultAsync(exportFormat, protectedByPassword ? password : null, output, cancellation), cancellation);
                    cancellation.ThrowIfCancellationRequested();
                    File.Move(temp, destination.Path, overwrite: true);
                }
                finally
                {
                    try { File.Delete(temp); }
                    catch (Exception error) when (error is IOException or UnauthorizedAccessException) { }
                    if (!exportPersonal && !cancellation.IsCancellationRequested) Props.Changed();
                }
                if (backupPassword.Current is { } backup) backup.Password = "";
                if (confirmPassword.Current is { } confirm) confirm.Password = "";
                Props.Notify(t.Get("Transfer.VaultExported"), InfoBarSeverity.Success);
            }

            var title = Props.IsExport ? t.Get("Transfer.ExportVault") : t.Get("Transfer.ImportVault");
            return ToolPage(VStack(16, HStack(12, Title(title), busy ? BusyRing() : null),
                !Props.IsExport ? Surface(VStack(10,
                    Description(t.Get("Transfer.DuplicateImportWarning")),
                    Choice(t.Get("Transfer.DestinationVault"),
                        [t.Get("Vault.MyVault"), .. (canImportOrganization ? organizations.Select(org => org.Name) : [])],
                        personal ? 0 : orgIndex < 0 ? -1 : orgIndex + 1, i =>
                        {
                            setDestinationOrganization(i == 0 ? null : organizations[i - 1].Id);
                            setDestinationCollection(null);
                        }).Header(t.Get("Transfer.DestinationVault")).Width(270).IsEnabled(!busy),
                    personal && !canImportPersonal ? Description(t.Get("Transfer.PersonalImportDisabled")) : null,
                    personal ? Choice(t.Get("Transfer.DestinationFolder"),
                        [t.Get("Common.NoFolder"), .. folders.Select(folder => folder.Name)], targetIndex,
                        i => setDestinationFolder(i == 0 ? null : folders[i - 1].Id))
                        .Header(t.Get("Transfer.DestinationFolder")).Width(270).IsEnabled(canImportPersonal && !busy) :
                        Choice(t.Get("Vault.Collection"), collections.Select(collection => collection.Name).ToArray(),
                            collectionIndex, i => setDestinationCollection(collections[i].Id))
                            .Header(t.Get("Vault.Collection")).Width(270).IsEnabled(canImportOrganization && orgIndex >= 0 && !busy),
                    personal ? targetIndex < 0 ? Description(t.Get("Transfer.DestinationFolderUnavailable"))
                        : destinationFolder is null ? null : Description(t.Get("Transfer.DestinationFolderHint"))
                        : Description(t.Get("Transfer.DestinationCollectionHint")),
                    Choice(t.Get("Transfer.FileFormat"), importFormats.Select(choice => choice.Label).ToArray(), importFormatIndex, i =>
                    {
                        if (importPassword.Current is { } passwordBox) passwordBox.Password = "";
                        setImportFormat(importFormats[i].Format);
                        setImportFile(null);
                        setKeyFile(null);
                    }).Header(t.Get("Transfer.FileFormat")).Width(270).IsEnabled(!busy),
                    Description(t.Get("Transfer.ApplePasswordsImportHint")).IsVisible(importFormat == VaultImportFormat.ApplePasswordsCsv)
                        .WithKey("apple-passwords-import-hint"),
                    Description(t.Get("Transfer.LastPassImportHint")).IsVisible(importFormat == VaultImportFormat.LastPassCsv)
                        .WithKey("lastpass-import-hint"),
                    Description(t.Get("Transfer.KeeperImportHint")).IsVisible(importFormat is VaultImportFormat.KeeperJson or VaultImportFormat.KeeperCsv)
                        .WithKey("import-keeper-hint"),
                    Description(t.Get("Transfer.DashlaneImportHint")).IsVisible(importFormat == VaultImportFormat.DashlaneCsv)
                        .WithKey("dashlane-import-hint"),
                    Description(t.Get("Transfer.ProtonPassImportHint")).IsVisible(importFormat == VaultImportFormat.ProtonPassJson)
                        .WithKey("proton-pass-import-hint"),
                    Description(t.Get("Transfer.OnePasswordImportHint")).IsVisible(importFormat == VaultImportFormat.OnePassword1Pux)
                        .WithKey("one-password-import-hint"),
                    Choice(t.Get("Transfer.DataSource"), [t.Get("Transfer.LocalFile"), t.Get("Transfer.PasteData")],
                        usePaste ? 1 : 0, i => { setPasteMode(i == 1); setHasPaste(false); setImportFile(null); })
                        .Header(t.Get("Transfer.DataSource")).IsEnabled(!busy && !importingKeePass)
                        .IsVisible(!importingKeePass).WithKey("import-data-source"),
                    usePaste ? TextBox(onChanged: text => setHasPaste(!string.IsNullOrWhiteSpace(text)),
                        header: t.Get("Transfer.FileContents")).Ref(pastedData).CornerRadius(Radius).MinHeight(110).IsEnabled(!busy)
                        .Set(box =>
                        {
                            box.AcceptsReturn = true;
                            box.TextWrapping = TextWrapping.Wrap;
                            box.IsSpellCheckEnabled = false;
                            box.IsTextPredictionEnabled = false;
                            EnterToSubmit.Bind(box, () => _ = Run(Import));
                        }) :
                    usePaste ? null : HStack(8, IconButton(t.Get("Send.ChooseFile"), "\uE8B7", () => _ = Run(PickImport)).IsEnabled(!busy),
                        importFile is null ? null : Caption(Path.GetFileName(importFile)).VAlign(VerticalAlignment.Center)),
                    Description(t.Get("Transfer.KeePassImportHint")).IsVisible(importingKeePass).WithKey("keepass-import-hint"),
                    HStack(8, IconButton(t.Get("Transfer.ChooseKeePassKeyFile"), "\uE192", () => _ = Run(PickKeePassKey)).IsEnabled(!busy),
                        Caption(keyFile is null ? "" : Path.GetFileName(keyFile)).VAlign(VerticalAlignment.Center),
                        ActionGlyph(t.Get("Common.Remove"), "\uE711", () => setKeyFile(null)).IsEnabled(!busy)
                            .IsVisible(keyFile is not null)).IsVisible(importingKeePass).WithKey("keepass-key-file"),
                    PasswordBox().Header(t.Get(importingKeePass ? "Transfer.KeePassPassword" : "Transfer.BackupPasswordHint"))
                        .Ref(importPassword).CornerRadius(Radius).IsEnabled(!busy)
                        .IsVisible(importingKeePass || importFormat == VaultImportFormat.BitwardenJson).WithKey("import-password")
                        .Set(box => EnterToSubmit.Bind(box, () => _ = Run(Import))),
                    IconButton(t.Get("Settings.Import"), "\uE898", () => _ = Run(Import)).AccentButton()
                        .IsEnabled(canImport && (usePaste ? hasPaste : importFile is not null) && !busy)
                        .HAlign(HorizontalAlignment.Left))) :
                Surface(VStack(10,
                    Choice(t.Get("Transfer.ExportFrom"), [t.Get("Vault.MyVault"), .. exportOwners.Select(owner => owner.Name)],
                        exportPersonal ? 0 : exportOwnerIndex < 0 ? -1 : exportOwnerIndex + 1, i =>
                        {
                            Guid? owner = i == 0 ? null : exportOwners[i - 1].Id;
                            var format = owner is not null && exportFormat == VaultExportFormat.Zip
                                ? VaultExportFormat.PasswordProtectedJson : exportFormat;
                            setExport((owner, format));
                        }).Header(t.Get("Transfer.ExportFrom")).Width(270).IsEnabled(!busy).WithKey("export-owner"),
                    Description(t.Get("Transfer.YourOrganizationHasDisabledVaultExport"))
                        .IsVisible(exportPersonal && !canExportPersonal).WithKey("personal-export-policy"),
                    Description(t.Get("Transfer.ManagedExportHint")).IsVisible(!exportPersonal).WithKey("managed-export-hint"),
                    FormatSelector(personalFormats, exportPersonal, "personal-export-formats"),
                    FormatSelector(organizationFormats, !exportPersonal, "organization-export-formats"),
                    Description(exportFormat switch
                    {
                        VaultExportFormat.PasswordProtectedJson => t.Get("Transfer.PasswordProtectedExportHint"),
                        VaultExportFormat.AccountRestrictedJson => t.Get(exportPersonal ? "Transfer.AccountRestrictedExportHint"
                            : "Transfer.OrganizationRestrictedExportHint"),
                        VaultExportFormat.Csv => t.Get("Transfer.PlaintextCsvWarning"),
                        VaultExportFormat.Zip => t.Get("Transfer.PlaintextZipWarning"),
                        _ => t.Get("Transfer.PlaintextExportWarning"),
                    }).WithKey("export-format-description"),
                    PasswordBox().Header(t.Get("Common.MasterPassword")).Ref(masterPassword).MaxLength(1024)
                        .CornerRadius(Radius).IsEnabled(canExport && !busy).Set(box => EnterToSubmit.Bind(box, () => _ = Run(Export))).WithKey("export-master-password"),
                    PasswordBox().Header(t.Get("Transfer.BackupPassword")).Ref(backupPassword).MaxLength(1024)
                        .CornerRadius(Radius).IsEnabled(canExport && !busy).Set(box => EnterToSubmit.Bind(box, () => _ = Run(Export))).IsVisible(passwordExport).WithKey("export-backup-password"),
                    PasswordBox().Header(t.Get("Transfer.ConfirmBackupPassword")).Ref(confirmPassword).MaxLength(1024)
                        .CornerRadius(Radius).IsEnabled(canExport && !busy).Set(box => EnterToSubmit.Bind(box, () => _ = Run(Export))).IsVisible(passwordExport).WithKey("export-confirm-password"),
                    IconButton(t.Get("Settings.Export"), "\uE896", () => _ = Run(Export)).AccentButton()
                        .IsEnabled(canExport && !busy).HAlign(HorizontalAlignment.Left)))))
                .Set(control => Props.ScrollPosition.Attach(control));
        }
    }
}
