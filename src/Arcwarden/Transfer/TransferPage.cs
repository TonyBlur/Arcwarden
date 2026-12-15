using System.Runtime.CompilerServices;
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
using Windows.ApplicationModel.DataTransfer;
using static Arcwarden.UiStyle;
using static Microsoft.UI.Reactor.Factories;

namespace Arcwarden;

internal sealed partial class VaultWindow
{
    private sealed record TransferProps(UiText Text, VaultSession Session, bool IsExport,
        Action<string, InfoBarSeverity> Notify, Action Changed, VaultItems Vault, PageScrollPosition ScrollPosition,
        GeneratorProps Generator);

    private enum TransferActivity { Idle, Other, Importing, CancelingImport }

    private sealed class TransferPage : Component<TransferProps>
    {
        private static readonly ConditionalWeakTable<TextBox, ImportPasteBinding> PasteBindings = new();

        private sealed class ImportPasteBinding
        {
            internal Action<TextBox>? Paste { private get; set; }

            internal ImportPasteBinding(TextBox box)
            {
                box.Paste += OnPaste;
                box.Unloaded += OnUnloaded;
            }

            private void OnPaste(object sender, TextControlPasteEventArgs args)
            {
                if (sender is not TextBox { IsReadOnly: false } box || Paste is not { } paste) return;
                args.Handled = true;
                paste(box);
            }

            private void OnUnloaded(object sender, RoutedEventArgs args)
            {
                if (sender is not TextBox box) return;
                box.Paste -= OnPaste;
                box.Unloaded -= OnUnloaded;
                PasteBindings.Remove(box);
                Paste = null;
            }
        }

        private static bool NeedsCompactPasteView(string text)
        {
            if (text.Length > 16_384) return true;

            var lineBreaks = 0;
            foreach (var character in text)
                if (character is '\n' or '\r' && ++lineBreaks >= 256) return true;
            return false;
        }

        private static DataPackageView ReadImportClipboard() => Clipboard.GetContent();

        private static async Task<byte[]> ReadLocalImportAsync(string path, int limit, CancellationToken cancellation)
        {
            cancellation.ThrowIfCancellationRequested();
            await using var source = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read,
                65536, FileOptions.Asynchronous | FileOptions.SequentialScan);
            var size = source.Length;
            if (size <= 0 || size > limit) throw new VaultInputException();
            var bytes = new byte[(int)size];
            try
            {
                await source.ReadExactlyAsync(bytes, cancellation).ConfigureAwait(false);
                return bytes;
            }
            catch
            {
                CryptographicOperations.ZeroMemory(bytes);
                throw;
            }
        }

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
            var (stagedLength, setStagedLength) = UseState(0);
            var stagedPaste = UseRef<string?>(null);
            var (activity, setActivity) = UseState(TransferActivity.Idle);
            var busy = activity != TransferActivity.Idle;
            var pastedData = this.UseElementRef<TextBox>();
            var importPassword = this.UseElementRef<PasswordBox>();
            var masterPassword = this.UseElementRef<PasswordBox>();
            var backupPassword = this.UseElementRef<PasswordBox>();
            var confirmPassword = this.UseElementRef<PasswordBox>();
            var passwordExport = exportFormat == VaultExportFormat.PasswordProtectedJson;
            var (backupGenerator, setBackupGenerator) = UseState<Guid?>(null);
            var currentBackupGenerator = UseRef<Guid?>(null);
            var importingKeePass = importFormat == VaultImportFormat.KeePassKdbx;
            var usePaste = pasteMode && !importingKeePass;
            var pending = UseRef<CancellationTokenSource?>(null);
            UseEffect(() => () =>
            {
                currentBackupGenerator.Current = null;
                stagedPaste.Current = null;
                var request = pending.Current;
                pending.Current = null;
                request?.Cancel();
            }, []);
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
            var canGenerateBackup = canExport && passwordExport && !busy;
            var minimumBackupLength = VaultSession.MinimumBackupPasswordLength;

            void CloseBackupGenerator(Guid request)
            {
                if (currentBackupGenerator.Current != request) return;
                currentBackupGenerator.Current = null;
                setBackupGenerator(null);
            }

            UseEffect(() =>
            {
                if (!canGenerateBackup && currentBackupGenerator.Current is { } request)
                    CloseBackupGenerator(request);
            }, canGenerateBackup);

            void ClearBackupPasswords()
            {
                if (backupPassword.Current is { } backup) backup.Password = "";
                if (confirmPassword.Current is { } confirm) confirm.Password = "";
            }

            void ChangeExport(Guid? owner, VaultExportFormat format)
            {
                if (export == (owner, format)) return;
                if (currentBackupGenerator.Current is { } request) CloseBackupGenerator(request);
                ClearBackupPasswords();
                setExport((owner, format));
            }

            void OpenBackupGenerator()
            {
                if (!canGenerateBackup || currentBackupGenerator.Current is not null || !Props.Generator.IsCurrentUnlockedView())
                    return;
                var request = Guid.NewGuid();
                currentBackupGenerator.Current = request;
                setBackupGenerator(request);
            }

            Element BackupGenerator(Guid request)
            {
                bool CanFill() => currentBackupGenerator.Current == request && canGenerateBackup
                    && Props.Generator.IsCurrentUnlockedView() && (!exportPersonal || Props.Session.CanExportPersonalVault);
                return new ComponentElement(typeof(GeneratorPage), Props.Generator with
                {
                    UsePassword = password =>
                    {
                        if (!CanFill() || password.Length < minimumBackupLength) return;
                        if (backupPassword.Current is { } backup && confirmPassword.Current is { } confirmation)
                        {
                            backup.Password = password;
                            confirmation.Password = password;
                        }
                    },
                    Close = () => CloseBackupGenerator(request),
                    IsCurrentUnlockedView = CanFill,
                    MinimumValueLength = minimumBackupLength,
                }).WithKey($"backup-generator:{request:N}");
            }
            var personal = destinationOrganization is null;
            var canImportPersonal = Props.Session.CanImportPersonalVault;
            var canImportOrganization = Props.Session.CanImportOrganizationVault;
            var comparer = UseMemo(() => StringComparer.Create(t.Culture, ignoreCase: true), t.Culture);
            var folders = UseMemo(() => Props.Vault.Folders.OrderBy(folder => folder.Name, comparer).ToArray(), Props.Vault.Folders, comparer);
            var managed = UseMemo(() => Props.Vault.Collections.Where(collection => collection.CanManage && collection.CanAddItems)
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
                (VaultImportFormat.PassboltCsv, "Passbolt (.csv)", [".csv"]),
                (VaultImportFormat.ZohoVaultCsv, "Zoho Vault (.csv)", [".csv"]),
                (VaultImportFormat.RememBearCsv, "RememBear (.csv)", [".csv"]),
                (VaultImportFormat.TrueKeyCsv, "True Key (.csv)", [".csv"]),
                (VaultImportFormat.PasskyJson, "Passky (.json)", [".json"]),
                (VaultImportFormat.KasperskyTxt, "Kaspersky Password Manager (.txt)", [".txt"]),
                (VaultImportFormat.KeeperJson, "Keeper (.json)", [".json"]),
                (VaultImportFormat.KeeperCsv, "Keeper (.csv)", [".csv"]),
                (VaultImportFormat.DelineaCsv, "Delinea Secret Server (.csv)", [".csv"]),
                (VaultImportFormat.DelineaXml, "Delinea Secret Server (.xml)", [".xml"]),
                (VaultImportFormat.PasswordBossJson, "Password Boss (.json)", [".json"]),
                (VaultImportFormat.DashlaneCsv, "Dashlane (.csv, .zip)", [".csv", ".zip"]),
                (VaultImportFormat.DashlaneJson, "Dashlane (.json)", [".json"]),
                (VaultImportFormat.EnpassJson, "Enpass (.json)", [".json"]),
                (VaultImportFormat.EnpassCsv, "Enpass (.csv)", [".csv"]),
                (VaultImportFormat.RoboFormCsv, "RoboForm (.csv)", [".csv"]),
                (VaultImportFormat.MSecureCsv, "mSecure (.csv)", [".csv"]),
                (VaultImportFormat.MykiCsv, "Myki (.csv)", [".csv"]),
                (VaultImportFormat.OnePasswordCsv, "1Password (.csv)", [".csv"]),
                (VaultImportFormat.OnePasswordWindowsSv, t.Get("Transfer.OnePasswordWindowsSv"), [".sv", ".csv"]),
                (VaultImportFormat.OnePassword1Pif, "1Password (.1pif)", [".1pif"]),
                (VaultImportFormat.OnePassword1Pux, "1Password (.1pux, .json, .data)", [".1pux", ".json", ".data"]),
                (VaultImportFormat.KeePassXCsv, "KeePassX / KeePassXC (.csv)", [".csv"]),
                (VaultImportFormat.KeePassXml, "KeePass 2 (.xml)", [".xml"]),
                (VaultImportFormat.PasswordSafeXml, "Password Safe (.xml)", [".xml"]),
                (VaultImportFormat.SafeInCloudXml, "SafeInCloud (.xml)", [".xml"]),
                (VaultImportFormat.StickyPasswordXml, "Sticky Password (.xml)", [".xml"]),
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
                    i => { if (visible && i >= 0 && i < labels.Length) ChangeExport(exportOrganization, (VaultExportFormat)i); })
                    .Header(t.Get("Transfer.FileFormat")).Width(270).IsEnabled(visible && canExport && !busy)
                    .IsVisible(visible).WithKey(key);

            bool OwnsTransfer(CancellationToken token) => pending.Current is { } request && request.Token == token;

            void ClearPaste()
            {
                stagedPaste.Current = null;
                setStagedLength(0);
                if (pastedData.Current is { } sourceBox) sourceBox.Text = "";
                setHasPaste(false);
            }

            void ClearImportInputs()
            {
                setImportFile(null);
                ClearPaste();
                setKeyFile(null);
            }

            void CancelImport()
            {
                if (activity != TransferActivity.Importing || pending.Current is not { IsCancellationRequested: false } request)
                    return;
                setActivity(TransferActivity.CancelingImport);
                request.Cancel();
            }

            void StartImport() => _ = Run(Import, TransferActivity.Importing);

            async Task Run(Func<CancellationToken, Task> task, TransferActivity operation = TransferActivity.Other)
            {
                var isCurrentView = Props.Generator.IsCurrentUnlockedView;
                if (window is null || pending.Current is not null || !isCurrentView()) return;
                var initialVaultRevision = Props.Session.Revision;
                using var request = new CancellationTokenSource();
                pending.Current = request;
                setActivity(operation);
                try { await task(request.Token); }
                catch (KeePassCredentialsException)
                {
                    if (!request.IsCancellationRequested && isCurrentView())
                        Props.Notify(t.Get("Transfer.KeePassCredentialsFailed"), InfoBarSeverity.Error);
                }
                catch (VaultImportUnconfirmedException)
                {
                    if (isCurrentView())
                    {
                        if (OwnsTransfer(request.Token)) ClearImportInputs();
                        Props.Notify(t.Get("Transfer.ImportResultUnconfirmed"), InfoBarSeverity.Warning);
                    }
                }
                catch (OperationCanceledException) when (request.IsCancellationRequested)
                {
                    if (operation == TransferActivity.Importing && OwnsTransfer(request.Token) && isCurrentView())
                        Props.Notify(t.Get("Transfer.ImportCanceled"), InfoBarSeverity.Informational);
                }
                catch (Exception error) when (error is VaultInputException or BitwardenException or CryptographicException
                    or IOException or UnauthorizedAccessException or HttpRequestException or InvalidOperationException
                    or JsonException or System.Xml.XmlException or FormatException or MalformedLineException or OperationCanceledException
                    or System.Runtime.InteropServices.COMException)
                {
                    if (!request.IsCancellationRequested && isCurrentView())
                    {
                        if (operation == TransferActivity.Importing && Props.Session.Revision != initialVaultRevision)
                            Props.Changed();
                        Props.Notify(t.Get("Transfer.TransferFailed"), InfoBarSeverity.Error);
                    }
                }
                finally
                {
                    if (OwnsTransfer(request.Token))
                    {
                        pending.Current = null;
                        setActivity(TransferActivity.Idle);
                    }
                }
            }

            void PasteImportData(TextBox? selection = null) => _ = Run(async cancellation =>
            {
                if (!usePaste) return;

                var previous = selection?.Text ?? "";
                var start = selection?.SelectionStart ?? 0;
                var end = start + (selection?.SelectionLength ?? 0);
                var clipboard = ReadImportClipboard();
                var text = clipboard.Contains(StandardDataFormats.Text)
                    ? await clipboard.GetTextAsync().AsTask(cancellation)
                    : "";
                if (text.Length == 0)
                {
                    if (OwnsTransfer(cancellation) && Props.Generator.IsCurrentUnlockedView())
                        Props.Notify(t.Get("Transfer.PasteNoText"), InfoBarSeverity.Informational);
                    return;
                }

                var (proposed, compact, hasText) = await Task.Run<(string?, bool, bool)>(() =>
                {
                    if (text.Length > VaultSession.MaxTransferBytes - (previous.Length - (end - start)))
                        return (null, false, false);
                    var value = previous.Length == end - start
                        ? text : string.Concat(previous.AsSpan(0, start), text, previous.AsSpan(end));
                    return Encoding.UTF8.GetByteCount(value) > VaultSession.MaxTransferBytes
                        ? (null, false, false) : (value, NeedsCompactPasteView(value), !string.IsNullOrWhiteSpace(value));
                }, cancellation);
                if (!OwnsTransfer(cancellation) || cancellation.IsCancellationRequested ||
                    !Props.Generator.IsCurrentUnlockedView()) return;

                if (proposed is null)
                {
                    Props.Notify(t.Get("Transfer.PasteTooLarge"), InfoBarSeverity.Error);
                    return;
                }

                if (compact)
                {
                    if (pastedData.Current is { } box) box.Text = "";
                    stagedPaste.Current = proposed;
                    setStagedLength(proposed.Length);
                    setHasPaste(hasText);
                }
                else
                {
                    stagedPaste.Current = null;
                    setStagedLength(0);
                    if (pastedData.Current is { } box)
                    {
                        box.Text = proposed;
                        if (selection is not null) box.Select(Math.Min(start + text.Length, box.Text.Length), 0);
                    }
                    setHasPaste(hasText);
                }
            });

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
                var session = Props.Session;
                var isCurrentView = Props.Generator.IsCurrentUnlockedView;
                var text = usePaste ? stagedPaste.Current ?? pastedData.Current?.Text : null;
                if (usePaste ? string.IsNullOrWhiteSpace(text) : importFile is null) return;
                var password = importPassword.Current?.Password;
                if (importPassword.Current is { } passwordBox) passwordBox.Password = "";

                var count = await Task.Run(async () =>
                {
                    byte[]? input = null;
                    byte[]? keyInput = null;
                    try
                    {
                        if (usePaste)
                        {
                            if (text!.Length > VaultSession.MaxTransferBytes ||
                                Encoding.UTF8.GetByteCount(text) > VaultSession.MaxTransferBytes) throw new VaultInputException();
                            cancellation.ThrowIfCancellationRequested();
                            input = Encoding.UTF8.GetBytes(text);
                        }
                        else
                            input = await ReadLocalImportAsync(importFile!, VaultSession.MaxTransferBytes, cancellation).ConfigureAwait(false);
                        if (importingKeePass && keyFile is not null)
                            keyInput = await ReadLocalImportAsync(keyFile, VaultSession.MaxKeePassKeyFileBytes, cancellation).ConfigureAwait(false);

                        Task<int> import;
                        if (importingKeePass)
                        {
                            var keePassPassword = string.IsNullOrEmpty(password) ? null : password;
                            import = destinationOrganization is { } owner && destinationCollection is { } collection
                                ? session.ImportOrganizationKeePassDatabaseAsync(input, keePassPassword, keyInput, owner, collection, cancellation)
                                : session.ImportKeePassDatabaseAsync(input, keePassPassword, keyInput, destinationFolder, cancellation);
                        }
                        else
                            import = destinationOrganization is { } org && destinationCollection is { } target
                                ? session.ImportOrganizationBackupAsync(input, importFormat, password, org, target, cancellation)
                                : session.ImportBackupAsync(input, importFormat, password, destinationFolder, cancellation);
                        return await import.ConfigureAwait(false);
                    }
                    finally
                    {
                        if (input is not null) CryptographicOperations.ZeroMemory(input);
                        if (keyInput is not null) CryptographicOperations.ZeroMemory(keyInput);
                    }
                }, cancellation);

                if (!isCurrentView()) return;
                if (OwnsTransfer(cancellation)) ClearImportInputs();
                try
                {
                    cancellation.ThrowIfCancellationRequested();
                    await session.SyncAsync(cancellation);
                }
                catch (Exception error) when (error is BitwardenException or HttpRequestException or OperationCanceledException)
                {
                    if (isCurrentView())
                        Props.Notify(t.Format("Transfer.ImportedNeedsSync", count), InfoBarSeverity.Informational);
                    return;
                }
                if (isCurrentView())
                {
                    Props.Changed();
                    Props.Notify(t.Format("Transfer.Imported", count), InfoBarSeverity.Success);
                }
            }

            async Task Export(CancellationToken cancellation)
            {
                if (!canExport || currentBackupGenerator.Current is not null || (!exportPersonal && exportFormat == VaultExportFormat.Zip)) return;
                var master = masterPassword.Current?.Password ?? "";
                var password = backupPassword.Current?.Password ?? "";
                var protectedByPassword = passwordExport;
                if (master.Length == 0 || (protectedByPassword && (password.Length < minimumBackupLength || password != confirmPassword.Current?.Password)))
                {
                    Props.Notify(protectedByPassword
                            ? t.Format("Transfer.BackupPasswordRequired", minimumBackupLength)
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
                var skippedAttachments = 0;
                try
                {
                    await using (var output = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None,
                        65536, FileOptions.Asynchronous))
                    {
                        if (exportOrganization is { } owner)
                            await Task.Run(() => Props.Session.ExportOrganizationVaultAsync(owner, exportFormat, master,
                                protectedByPassword ? password : null, output, cancellation), cancellation);
                        else
                            skippedAttachments = await Task.Run(() => Props.Session.ExportVaultWithSkippedAttachmentsAsync(exportFormat,
                                protectedByPassword ? password : null, output, cancellation), cancellation);
                    }
                    cancellation.ThrowIfCancellationRequested();
                    File.Move(temp, destination.Path, overwrite: true);
                }
                finally
                {
                    try { File.Delete(temp); }
                    catch (Exception error) when (error is IOException or UnauthorizedAccessException) { }
                    if (!exportPersonal && !cancellation.IsCancellationRequested) Props.Changed();
                }
                ClearBackupPasswords();
                if (skippedAttachments == 0) Props.Notify(t.Get("Transfer.VaultExported"), InfoBarSeverity.Success);
                else Props.Notify(t.Format("Transfer.VaultExportedWithMissingAttachments", skippedAttachments), InfoBarSeverity.Warning);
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
                        if (i < 0 || i >= importFormats.Length) return;
                        if (importFormats[i].Format == VaultImportFormat.KeePassKdbx) ClearPaste();
                        if (importPassword.Current is { } passwordBox) passwordBox.Password = "";
                        setImportFormat(importFormats[i].Format);
                        setImportFile(null);
                        setKeyFile(null);
                    }).Header(t.Get("Transfer.FileFormat")).Width(270).IsEnabled(!busy),
                    Description(t.Get("Transfer.ApplePasswordsImportHint")).IsVisible(importFormat == VaultImportFormat.ApplePasswordsCsv)
                        .WithKey("apple-passwords-import-hint"),
                    Description(t.Get("Transfer.LastPassImportHint")).IsVisible(importFormat == VaultImportFormat.LastPassCsv)
                        .WithKey("lastpass-import-hint"),
                    Description(t.Get("Transfer.ZohoVaultImportHint")).IsVisible(importFormat == VaultImportFormat.ZohoVaultCsv)
                        .TextWrapping().WithKey("zoho-vault-import-hint"),
                    Description(t.Get("Transfer.RememBearImportHint")).IsVisible(importFormat == VaultImportFormat.RememBearCsv)
                        .TextWrapping().WithKey("remembear-import-hint"),
                    Description(t.Get("Transfer.PasskyImportHint")).IsVisible(importFormat == VaultImportFormat.PasskyJson)
                        .TextWrapping().WithKey("passky-import-hint"),
                    Description(t.Get("Transfer.PassboltImportHint")).IsVisible(importFormat == VaultImportFormat.PassboltCsv)
                        .TextWrapping().WithKey("passbolt-import-hint"),
                    Description(t.Get("Transfer.KasperskyImportHint")).IsVisible(importFormat == VaultImportFormat.KasperskyTxt)
                        .TextWrapping().WithKey("kaspersky-import-hint"),
                    Description(t.Get("Transfer.KeeperImportHint")).IsVisible(importFormat is VaultImportFormat.KeeperJson or VaultImportFormat.KeeperCsv)
                        .WithKey("import-keeper-hint"),
                    Description(t.Get("Transfer.PasswordBossImportHint")).IsVisible(importFormat == VaultImportFormat.PasswordBossJson)
                        .TextWrapping().WithKey("import-password-boss-hint"),
                    Description(t.Get("Transfer.DashlaneImportHint")).IsVisible(importFormat == VaultImportFormat.DashlaneCsv)
                        .WithKey("dashlane-import-hint"),
                    Description(t.Get("Transfer.ProtonPassImportHint")).IsVisible(importFormat == VaultImportFormat.ProtonPassJson)
                        .WithKey("proton-pass-import-hint"),
                    Description(t.Get("Transfer.MSecureImportHint")).IsVisible(importFormat == VaultImportFormat.MSecureCsv)
                        .TextWrapping().WithKey("msecure-import-hint"),
                    Description(t.Get("Transfer.MykiImportHint")).IsVisible(importFormat == VaultImportFormat.MykiCsv)
                        .TextWrapping(),
                    Description(t.Get("Transfer.OnePasswordWindowsSvHint")).IsVisible(importFormat == VaultImportFormat.OnePasswordWindowsSv)
                        .TextWrapping().WithKey("onepassword-windows-sv-hint"),
                    Description(t.Get("Transfer.OnePasswordPifImportHint")).IsVisible(importFormat == VaultImportFormat.OnePassword1Pif)
                        .WithKey("onepassword-pif-hint"),
                    Description(t.Get("Transfer.OnePasswordImportHint")).IsVisible(importFormat == VaultImportFormat.OnePassword1Pux)
                        .WithKey("one-password-import-hint"),
                    Choice(t.Get("Transfer.DataSource"), [t.Get("Transfer.LocalFile"), t.Get("Transfer.PasteData")],
                        usePaste ? 1 : 0, i =>
                        {
                            if (i is not (0 or 1) || (i == 1) == usePaste) return;
                            ClearPaste();
                            setPasteMode(i == 1);
                            setImportFile(null);
                        })
                        .Header(t.Get("Transfer.DataSource")).IsEnabled(!busy && !importingKeePass)
                        .IsVisible(!importingKeePass).WithKey("import-data-source"),
                    usePaste ? VStack(8,
                        TextBox(onChanged: text =>
                        {
                            if (stagedPaste.Current is null) setHasPaste(!string.IsNullOrWhiteSpace(text));
                        }, header: t.Get("Transfer.FileContents")).Ref(pastedData).CornerRadius(Radius).MinHeight(110).MaxHeight(200)
                            .IsVisible(stagedLength == 0)
                            .Set(box =>
                            {
                                box.AcceptsReturn = true;
                                box.IsReadOnly = busy;
                                Microsoft.UI.Xaml.Controls.ScrollViewer.SetVerticalScrollBarVisibility(box, ScrollBarVisibility.Auto);
                                box.TextWrapping = TextWrapping.Wrap;
                                box.IsSpellCheckEnabled = false;
                                box.IsTextPredictionEnabled = false;
                                EnterToSubmit.Bind(box, StartImport);
                                PasteBindings.GetValue(box, editor => new ImportPasteBinding(editor)).Paste = PasteImportData;
                            }),
                        stagedLength > 0
                            ? Description(t.Format("Transfer.PasteStaged", stagedLength)).TextWrapping()
                            : null,
                        HStack(8, IconButton(t.Get("Transfer.PasteFromClipboard"), "\uE77F", () => PasteImportData()).IsEnabled(!busy),
                            hasPaste || stagedLength > 0
                                ? Button(t.Get("Transfer.ClearPastedData"), ClearPaste).CornerRadius(Radius).IsEnabled(!busy) : null))
                        .WithKey("import-paste")
                        : HStack(8, IconButton(t.Get("Send.ChooseFile"), "\uE8B7", () => _ = Run(PickImport)).IsEnabled(!busy),
                            importFile is null ? null : Caption(Path.GetFileName(importFile)).VAlign(VerticalAlignment.Center)),
                    Description(t.Get("Transfer.KeePassXCsvImportHint")).IsVisible(importFormat == VaultImportFormat.KeePassXCsv)
                        .WithKey("keepassx-csv-import-hint"),
                    Description(t.Get("Transfer.KeePassImportHint")).IsVisible(importingKeePass).WithKey("keepass-import-hint"),
                    HStack(8, IconButton(t.Get("Transfer.ChooseKeePassKeyFile"), "\uE192", () => _ = Run(PickKeePassKey)).IsEnabled(!busy),
                        Caption(keyFile is null ? "" : Path.GetFileName(keyFile)).VAlign(VerticalAlignment.Center),
                        ActionGlyph(t.Get("Common.Remove"), "\uE711", () => setKeyFile(null)).IsEnabled(!busy)
                            .IsVisible(keyFile is not null)).IsVisible(importingKeePass).WithKey("keepass-key-file"),
                    PasswordBox().Header(t.Get(importingKeePass ? "Transfer.KeePassPassword" : "Transfer.BackupPasswordHint"))
                        .Ref(importPassword).CornerRadius(Radius).IsEnabled(!busy)
                        .IsVisible(importingKeePass || importFormat == VaultImportFormat.BitwardenJson).WithKey("import-password")
                        .Set(box => EnterToSubmit.Bind(box, StartImport)),
                    HStack(8, IconButton(t.Get("Settings.Import"), "\uE898", StartImport).AccentButton()
                            .IsEnabled(canImport && (usePaste ? hasPaste : importFile is not null) && !busy),
                        activity is TransferActivity.Importing or TransferActivity.CancelingImport
                            ? Button(t.Get("Common.Cancel"), CancelImport).CornerRadius(Radius)
                                .IsEnabled(activity == TransferActivity.Importing) : null)
                        .HAlign(HorizontalAlignment.Left))) :
                Surface(VStack(10,
                    Choice(t.Get("Transfer.ExportFrom"), [t.Get("Vault.MyVault"), .. exportOwners.Select(owner => owner.Name)],
                        exportPersonal ? 0 : exportOwnerIndex < 0 ? -1 : exportOwnerIndex + 1, i =>
                        {
                            if (i < 0 || i > exportOwners.Length) return;
                            Guid? owner = i == 0 ? null : exportOwners[i - 1].Id;
                            var format = owner is not null && exportFormat == VaultExportFormat.Zip
                                ? VaultExportFormat.PasswordProtectedJson : exportFormat;
                            ChangeExport(owner, format);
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
                    (Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                        PasswordBox().Header(t.Get("Transfer.BackupPassword")).Ref(backupPassword).MaxLength(1024)
                            .CornerRadius(Radius).IsEnabled(canGenerateBackup)
                            .Set(box => EnterToSubmit.Bind(box, () => _ = Run(Export))).Grid(row: 0, column: 0),
                        ActionGlyph(t.Get("Transfer.GenerateBackupPassword"), "\uE72C", OpenBackupGenerator)
                            .IsEnabled(canGenerateBackup).VAlign(VerticalAlignment.Bottom).Grid(row: 0, column: 1))
                        with { ColumnSpacing = 8 }).IsVisible(passwordExport).WithKey("export-backup-password"),
                    PasswordBox().Header(t.Get("Transfer.ConfirmBackupPassword")).Ref(confirmPassword).MaxLength(1024)
                        .CornerRadius(Radius).IsEnabled(canExport && !busy).Set(box => EnterToSubmit.Bind(box, () => _ = Run(Export))).IsVisible(passwordExport).WithKey("export-confirm-password"),
                    IconButton(t.Get("Settings.Export"), "\uE896", () => _ = Run(Export)).AccentButton()
                        .IsEnabled(canExport && !busy).HAlign(HorizontalAlignment.Left))),
                backupGenerator is { } request && canGenerateBackup ? BackupGenerator(request) : null))
                .Set(control => Props.ScrollPosition.Attach(control));
        }
    }
}
