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
                t.Choose("浏览器 (.csv)", "Browsers (.csv)"), "LastPass (.csv)", "1Password (.csv)", "KeePass 2 (.xml)"];
            string[] exportLabels = [
                t.Choose("密码保护的 JSON", "Password-protected JSON"), t.Choose("账户限制的 JSON", "Account-restricted JSON"),
                t.Choose("明文 JSON", "Unencrypted JSON"), t.Choose("明文 CSV", "Unencrypted CSV"),
                t.Choose("ZIP（含附件，明文）", "ZIP with attachments (unencrypted)")];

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
                        Props.Notify(t.Choose("未能确认导入结果。请先同步并检查密码库，避免重复导入。",
                            "The import could not be confirmed. Sync and check the vault before importing again."), InfoBarSeverity.Error);
                }
                catch (Exception error) when (error is VaultInputException or BitwardenException or CryptographicException
                    or IOException or UnauthorizedAccessException or HttpRequestException or InvalidOperationException
                    or JsonException or System.Xml.XmlException or FormatException or MalformedLineException or OperationCanceledException
                    or System.Runtime.InteropServices.COMException)
                {
                    if (!request.IsCancellationRequested)
                        Props.Notify(t.Choose("操作未完成。请检查文件格式、密码、磁盘空间或服务器。", "The operation failed. Check the file format, password, disk space, or server."),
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
                            Props.Notify(t.Choose($"已导入 {count} 项，请手动同步。", $"Imported {count} items. Sync the vault to see them."),
                                InfoBarSeverity.Informational);
                        return;
                    }
                    if (!cancellation.IsCancellationRequested)
                    {
                        Props.Changed();
                        Props.Notify(t.Choose($"已导入 {count} 项。", $"Imported {count} items."), InfoBarSeverity.Success);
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
                            ? t.Choose("请填写主密码并确认至少 12 个字符的备份密码。", "Enter the master password and confirm a backup password of at least 12 characters.")
                            : t.Choose("请输入主密码。", "Enter the master password."),
                        InfoBarSeverity.Error);
                    return;
                }
                if (!await Props.Session.VerifyMasterPasswordAsync(master, cancellation))
                {
                    Props.Notify(t.Choose("主密码验证失败。", "The master password could not be verified."), InfoBarSeverity.Error);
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
                Props.Notify(t.Choose("已导出密码库。", "Vault exported."), InfoBarSeverity.Success);
            }

            var title = Props.IsExport ? t.Choose("导出密码库", "Export vault") : t.Choose("导入密码库", "Import vault");
            var passwordExport = exportFormat == VaultExportFormat.PasswordProtectedJson;
            return ScrollView(VStack(16, HStack(12, Title(title), busy ? BusyRing() : null),
                !Props.IsExport ? Surface(VStack(10,
                    Subtitle(t.Choose("导入个人密码库", "Import personal vault")),
                    canImport ? null : Description(t.Choose("组织策略禁止导入个人密码库。", "Your organization has disabled imports to the personal vault.")),
                    Description(t.Choose("导入会创建新项目。重复导入同一份数据会产生重复项目。",
                        "Import creates new items. Importing the same data again creates duplicates.")),
                    Choice(t.Choose("文件格式", "File format"), importLabels, (int)importFormat, i =>
                    {
                        setImportFormat((VaultImportFormat)i);
                        setImportFile(null);
                    }).Header(t.Choose("文件格式", "File format")).IsEnabled(!busy),
                    Choice(t.Choose("数据来源", "Data source"), [t.Choose("本地文件", "Local file"), t.Choose("粘贴内容", "Paste data")],
                        pasteMode ? 1 : 0, i => { setPasteMode(i == 1); setHasPaste(false); setImportFile(null); })
                        .Header(t.Choose("数据来源", "Data source")).IsEnabled(!busy),
                    pasteMode ? TextBox(onChanged: text => setHasPaste(!string.IsNullOrWhiteSpace(text)),
                        header: t.Choose("文件内容", "File contents")).Ref(pastedData).CornerRadius(Radius).MinHeight(110).IsEnabled(!busy)
                        .Set(box =>
                        {
                            box.AcceptsReturn = true;
                            box.TextWrapping = TextWrapping.Wrap;
                            box.IsSpellCheckEnabled = false;
                            box.IsTextPredictionEnabled = false;
                            EnterToSubmit.Bind(box, () => _ = Run(Import));
                        }) :
                    HStack(8, IconButton(t.Choose("选择文件", "Choose file"), "\uE8B7", () => _ = Run(PickImport)).IsEnabled(!busy),
                        importFile is null ? null : Caption(Path.GetFileName(importFile)).VAlign(VerticalAlignment.Center)),
                    importFormat != VaultImportFormat.BitwardenJson ? null :
                    PasswordBox().Header(t.Choose("备份密码（仅密码保护的文件）", "Backup password (password-protected files only)"))
                        .Ref(importPassword).CornerRadius(Radius).IsEnabled(!busy)
                        .Set(box => EnterToSubmit.Bind(box, () => _ = Run(Import))),
                    IconButton(t.Choose("导入", "Import"), "\uE898", () => _ = Run(Import)).AccentButton()
                        .IsEnabled(canImport && (pasteMode ? hasPaste : importFile is not null) && !busy).HAlign(HorizontalAlignment.Left))) :
                Surface(VStack(10,
                    Subtitle(t.Choose("导出个人密码库", "Export personal vault")),
                    canExport ? null : Description(t.Choose("组织策略已禁用密码库导出。", "Your organization has disabled vault export.")),
                    Choice(t.Choose("文件格式", "File format"), exportLabels, (int)exportFormat, i => setExportFormat((VaultExportFormat)i))
                        .Header(t.Choose("文件格式", "File format")).Width(270).IsEnabled(canExport && !busy),
                    Description(exportFormat switch
                    {
                        VaultExportFormat.PasswordProtectedJson => t.Choose("使用备份密码可将文件导入其他账户。", "Use the backup password to import this file into another account."),
                        VaultExportFormat.AccountRestrictedJson => t.Choose("只能使用当前账户及其现有加密密钥导入。", "Only this account with its current encryption key can import this file."),
                        VaultExportFormat.Csv => t.Choose("明文 CSV 仅包含登录和安全笔记。能访问文件的人可以读取其中的密码。", "Unencrypted CSV includes only logins and secure notes. Anyone with the file can read its passwords."),
                        VaultExportFormat.Zip => t.Choose("ZIP 内含明文密码库及附件。能访问文件的人可以读取其中的内容。", "The ZIP contains an unencrypted vault and its attachments. Anyone with the file can read its contents."),
                        _ => t.Choose("能访问此明文文件的人可以读取其中的密码。", "Anyone with this unencrypted file can read its passwords."),
                    }),
                    PasswordBox().Header(t.Choose("主密码", "Master password")).Ref(masterPassword).MaxLength(1024)
                        .CornerRadius(Radius).IsEnabled(canExport && !busy).Set(box => EnterToSubmit.Bind(box, () => _ = Run(Export))),
                    !passwordExport ? null : PasswordBox().Header(t.Choose("备份密码", "Backup password")).Ref(backupPassword).MaxLength(1024)
                        .CornerRadius(Radius).IsEnabled(canExport && !busy).Set(box => EnterToSubmit.Bind(box, () => _ = Run(Export))),
                    !passwordExport ? null : PasswordBox().Header(t.Choose("确认备份密码", "Confirm backup password")).Ref(confirmPassword).MaxLength(1024)
                        .CornerRadius(Radius).IsEnabled(canExport && !busy).Set(box => EnterToSubmit.Bind(box, () => _ = Run(Export))),
                    IconButton(t.Choose("导出", "Export"), "\uE896", () => _ = Run(Export)).AccentButton()
                        .IsEnabled(canExport && !busy).HAlign(HorizontalAlignment.Left))))
                .MaxWidth(720).Padding(24));
        }
    }
}
