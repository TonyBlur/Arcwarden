using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Bytewarden.Core;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Reactor.Hooks;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.VisualBasic.FileIO;
using Microsoft.Windows.Storage.Pickers;
using static Microsoft.UI.Reactor.Factories;

namespace Bytewarden;

internal sealed partial class VaultWindow
{
    private sealed record TransferProps(UiText Text, VaultSession Session, bool IsExport,
        Action<string, InfoBarSeverity> Notify, Action Changed);

    private sealed class TransferPage : Component<TransferProps>
    {
        public override Element Render()
        {
            var t = Props.Text;
            var window = UseWindow();
            var (importFile, setImportFile) = UseState<string?>(null);
            var (importFormat, setImportFormat) = UseState(VaultImportFormat.BitwardenJson);
            var (exportFormat, setExportFormat) = UseState(VaultExportFormat.PasswordProtectedJson);
            var (pasteMode, setPasteMode) = UseState(false);
            var (hasPaste, setHasPaste) = UseState(false);
            var (busy, setBusy) = UseState(false);
            var pastedData = this.UseElementRef<TextBox>();
            var importPassword = this.UseElementRef<PasswordBox>();
            var masterPassword = this.UseElementRef<PasswordBox>();
            var backupPassword = this.UseElementRef<PasswordBox>();
            var confirmPassword = this.UseElementRef<PasswordBox>();
            var pending = UseRef<CancellationTokenSource?>(null);
            UseEffect(() => () => pending.Current?.Cancel(), []);
            var canExport = Props.IsExport && Props.Session.CanExportPersonalVault;
            var canImport = !Props.IsExport && Props.Session.CanImportPersonalVault;
            string[] importLabels = ["Bitwarden (.json)", "Bitwarden (.csv)",
                t.Get("Transfer.BrowsersCsv"), "LastPass (.csv)", "1Password (.csv)", "KeePass 2 (.xml)"];
            string[] exportLabels = [
                t.Get("Transfer.PasswordProtectedJSON"), t.Get("Transfer.AccountRestrictedJSON"),
                t.Get("Transfer.UnencryptedJSON"), t.Get("Transfer.UnencryptedCSV"),
                t.Get("Transfer.ZIPWithAttachmentsUnencrypted")];

            async Task Run(Func<CancellationToken, Task> task)
            {
                if (window is null || pending.Current is not null || !Props.Session.IsUnlocked) return;
                using var request = new CancellationTokenSource();
                pending.Current = request;
                setBusy(true);
                try { await task(request.Token); }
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
                picker.FileTypeFilter.Add(importFormat switch
                {
                    VaultImportFormat.BitwardenJson => ".json", VaultImportFormat.KeePassXml => ".xml", _ => ".csv",
                });
                var result = await picker.PickSingleFileAsync();
                if (result is not null && !cancellation.IsCancellationRequested) setImportFile(result.Path);
            }

            async Task Import(CancellationToken cancellation)
            {
                if (!Props.Session.CanImportPersonalVault) return;
                byte[]? input = null;
                try
                {
                    if (pasteMode)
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
                    var password = importPassword.Current?.Password;
                    var count = await Task.Run(() => Props.Session.ImportBackupAsync(input, importFormat, password, cancellation), cancellation);
                    if (cancellation.IsCancellationRequested) return;
                    setImportFile(null);
                    if (pastedData.Current is { } sourceBox) sourceBox.Text = "";
                    if (importPassword.Current is { } box) box.Password = "";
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
                finally { if (input is not null) CryptographicOperations.ZeroMemory(input); }
            }

            async Task Export(CancellationToken cancellation)
            {
                if (!Props.Session.CanExportPersonalVault) return;
                var master = masterPassword.Current?.Password ?? "";
                var password = backupPassword.Current?.Password ?? "";
                var protectedByPassword = exportFormat == VaultExportFormat.PasswordProtectedJson;
                if (master.Length == 0 || (protectedByPassword && (password.Length < 12 || password != confirmPassword.Current?.Password)))
                {
                    Props.Notify(protectedByPassword
                            ? t.Get("Transfer.BackupPasswordRequired")
                            : t.Get("Transfer.EnterTheMasterPassword"),
                        InfoBarSeverity.Error);
                    return;
                }
                if (!await Props.Session.VerifyMasterPasswordAsync(master, cancellation))
                {
                    Props.Notify(t.Get("Transfer.TheMasterPasswordCouldNotBeVerified"), InfoBarSeverity.Error);
                    return;
                }
                if (masterPassword.Current is { } masterBox) masterBox.Password = "";
                var ext = exportFormat switch { VaultExportFormat.Csv => ".csv", VaultExportFormat.Zip => ".zip", _ => ".json" };
                var picker = new FileSavePicker(window!.AppWindow.Id) { SuggestedFileName = "bytewarden-vault" };
                picker.FileTypeChoices.Add(exportLabels[(int)exportFormat], [ext]);
                var destination = await picker.PickSaveFileAsync();
                if (destination is null || cancellation.IsCancellationRequested) return;
                var temp = $"{destination.Path}.{Guid.NewGuid():N}.tmp";
                try
                {
                    await using (var output = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None,
                        65536, FileOptions.Asynchronous))
                        await Task.Run(() => Props.Session.ExportVaultAsync(exportFormat, protectedByPassword ? password : null,
                            output, cancellation), cancellation);
                    cancellation.ThrowIfCancellationRequested();
                    File.Move(temp, destination.Path, overwrite: true);
                }
                finally
                {
                    try { File.Delete(temp); }
                    catch (Exception error) when (error is IOException or UnauthorizedAccessException) { }
                }
                if (backupPassword.Current is { } backup) backup.Password = "";
                if (confirmPassword.Current is { } confirm) confirm.Password = "";
                Props.Notify(t.Get("Transfer.VaultExported"), InfoBarSeverity.Success);
            }

            var title = Props.IsExport ? t.Get("Transfer.ExportVault") : t.Get("Transfer.ImportVault");
            var passwordExport = exportFormat == VaultExportFormat.PasswordProtectedJson;
            return ScrollView(VStack(16, HStack(12, Title(title), busy ? BusyRing() : null),
                !Props.IsExport ? Surface(VStack(10,
                    Subtitle(t.Get("Transfer.ImportPersonalVault")),
                    canImport ? null : Description(t.Get("Transfer.PersonalImportDisabled")),
                    Description(t.Get("Transfer.DuplicateImportWarning")),
                    Choice(t.Get("Transfer.FileFormat"), importLabels, (int)importFormat, i =>
                    {
                        setImportFormat((VaultImportFormat)i);
                        setImportFile(null);
                    }).Header(t.Get("Transfer.FileFormat")).IsEnabled(!busy),
                    Choice(t.Get("Transfer.DataSource"), [t.Get("Transfer.LocalFile"), t.Get("Transfer.PasteData")],
                        pasteMode ? 1 : 0, i => { setPasteMode(i == 1); setHasPaste(false); setImportFile(null); })
                        .Header(t.Get("Transfer.DataSource")).IsEnabled(!busy),
                    pasteMode ? TextBox(onChanged: text => setHasPaste(!string.IsNullOrWhiteSpace(text)),
                        header: t.Get("Transfer.FileContents")).Ref(pastedData).CornerRadius(Radius).MinHeight(110).IsEnabled(!busy)
                        .Set(box =>
                        {
                            box.AcceptsReturn = true;
                            box.TextWrapping = TextWrapping.Wrap;
                            box.IsSpellCheckEnabled = false;
                            box.IsTextPredictionEnabled = false;
                            EnterToSubmit.Bind(box, () => _ = Run(Import));
                        }) :
                    HStack(8, IconButton(t.Get("Send.ChooseFile"), "\uE8B7", () => _ = Run(PickImport)).IsEnabled(!busy),
                        importFile is null ? null : Caption(Path.GetFileName(importFile)).VAlign(VerticalAlignment.Center)),
                    importFormat != VaultImportFormat.BitwardenJson ? null :
                    PasswordBox().Header(t.Get("Transfer.BackupPasswordHint"))
                        .Ref(importPassword).CornerRadius(Radius).IsEnabled(!busy)
                        .Set(box => EnterToSubmit.Bind(box, () => _ = Run(Import))),
                    IconButton(t.Get("Settings.Import"), "\uE898", () => _ = Run(Import)).AccentButton()
                        .IsEnabled(canImport && (pasteMode ? hasPaste : importFile is not null) && !busy).HAlign(HorizontalAlignment.Left))) :
                Surface(VStack(10,
                    Subtitle(t.Get("Transfer.ExportPersonalVault")),
                    canExport ? null : Description(t.Get("Transfer.YourOrganizationHasDisabledVaultExport")),
                    Choice(t.Get("Transfer.FileFormat"), exportLabels, (int)exportFormat, i => setExportFormat((VaultExportFormat)i))
                        .Header(t.Get("Transfer.FileFormat")).Width(270).IsEnabled(canExport && !busy),
                    Description(exportFormat switch
                    {
                        VaultExportFormat.PasswordProtectedJson => t.Get("Transfer.PasswordProtectedExportHint"),
                        VaultExportFormat.AccountRestrictedJson => t.Get("Transfer.AccountRestrictedExportHint"),
                        VaultExportFormat.Csv => t.Get("Transfer.PlaintextCsvWarning"),
                        VaultExportFormat.Zip => t.Get("Transfer.PlaintextZipWarning"),
                        _ => t.Get("Transfer.PlaintextExportWarning"),
                    }),
                    PasswordBox().Header(t.Get("Common.MasterPassword")).Ref(masterPassword).MaxLength(1024)
                        .CornerRadius(Radius).IsEnabled(canExport && !busy).Set(box => EnterToSubmit.Bind(box, () => _ = Run(Export))),
                    !passwordExport ? null : PasswordBox().Header(t.Get("Transfer.BackupPassword")).Ref(backupPassword).MaxLength(1024)
                        .CornerRadius(Radius).IsEnabled(canExport && !busy).Set(box => EnterToSubmit.Bind(box, () => _ = Run(Export))),
                    !passwordExport ? null : PasswordBox().Header(t.Get("Transfer.ConfirmBackupPassword")).Ref(confirmPassword).MaxLength(1024)
                        .CornerRadius(Radius).IsEnabled(canExport && !busy).Set(box => EnterToSubmit.Bind(box, () => _ = Run(Export))),
                    IconButton(t.Get("Settings.Export"), "\uE896", () => _ = Run(Export)).AccentButton()
                        .IsEnabled(canExport && !busy).HAlign(HorizontalAlignment.Left))))
                .MaxWidth(720).Padding(24));
        }
    }
}
