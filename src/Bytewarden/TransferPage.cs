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
            var (busy, setBusy) = UseState(false);
            var importPassword = this.UseElementRef<PasswordBox>();
            var masterPassword = this.UseElementRef<PasswordBox>();
            var backupPassword = this.UseElementRef<PasswordBox>();
            var confirmPassword = this.UseElementRef<PasswordBox>();
            var pending = UseRef<CancellationTokenSource?>(null);
            UseEffect(() => () => pending.Current?.Cancel());

            async Task Run(Func<CancellationToken, Task> task)
            {
                if (window is null || pending.Current is not null || !Props.Session.IsUnlocked) return;
                using var request = new CancellationTokenSource();
                pending.Current = request;
                setBusy(true);
                try { await task(request.Token); }
                catch (Exception error) when (error is VaultInputException or BitwardenException or CryptographicException
                    or IOException or UnauthorizedAccessException or HttpRequestException or InvalidOperationException
                    or JsonException or FormatException or MalformedLineException or OperationCanceledException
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
                picker.FileTypeFilter.Add(".json");
                picker.FileTypeFilter.Add(".csv");
                var result = await picker.PickSingleFileAsync();
                if (result is not null && !cancellation.IsCancellationRequested) setImportFile(result.Path);
            }

            async Task Import(CancellationToken cancellation)
            {
                if (importFile is null) return;
                var csv = Path.GetExtension(importFile).Equals(".csv", StringComparison.OrdinalIgnoreCase);
                await using var source = new FileStream(importFile, FileMode.Open, FileAccess.Read, FileShare.Read,
                    65536, FileOptions.Asynchronous | FileOptions.SequentialScan);
                if (source.Length is <= 0 or > VaultSession.MaxTransferBytes) throw new VaultInputException();
                var input = new byte[(int)source.Length];
                try
                {
                    await source.ReadExactlyAsync(input, cancellation);
                    var count = await Props.Session.ImportBackupAsync(input, csv, importPassword.Current?.Password, cancellation);
                    if (cancellation.IsCancellationRequested) return;
                    setImportFile(null);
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
                finally { CryptographicOperations.ZeroMemory(input); }
            }

            async Task Export(CancellationToken cancellation)
            {
                var master = masterPassword.Current?.Password ?? "";
                var password = backupPassword.Current?.Password ?? "";
                if (master.Length == 0 || password.Length < 12 || password != confirmPassword.Current?.Password)
                {
                    Props.Notify(t.Choose("请填写主密码并确认至少 12 个字符的备份密码。", "Enter the master password and confirm a backup password of at least 12 characters."),
                        InfoBarSeverity.Error);
                    return;
                }
                if (!await Props.Session.VerifyMasterPasswordAsync(master, cancellation))
                {
                    Props.Notify(t.Choose("主密码验证失败。", "The master password could not be verified."), InfoBarSeverity.Error);
                    return;
                }
                if (masterPassword.Current is { } masterBox) masterBox.Password = "";
                var picker = new FileSavePicker(window!.AppWindow.Id) { SuggestedFileName = "bytewarden-vault-encrypted" };
                picker.FileTypeChoices.Add(t.Choose("Bitwarden 加密 JSON", "Bitwarden encrypted JSON"), [".json"]);
                var destination = await picker.PickSaveFileAsync();
                if (destination is null || cancellation.IsCancellationRequested) return;
                var encrypted = await Props.Session.ExportBackupAsync(password, cancellation);
                var temp = $"{destination.Path}.{Guid.NewGuid():N}.tmp";
                try
                {
                    await File.WriteAllTextAsync(temp, encrypted, Encoding.UTF8, cancellation);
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
                Props.Notify(t.Choose("已保存加密备份。", "Encrypted backup saved."), InfoBarSeverity.Success);
            }

            var title = Props.IsExport ? t.Choose("导出密码库", "Export vault") : t.Choose("导入密码库", "Import vault");
            return ScrollView(VStack(16, HStack(12, Title(title), busy ? BusyRing() : null),
                !Props.IsExport ? Surface(VStack(10,
                    Subtitle(t.Choose("导入个人密码库", "Import personal vault")),
                    Description(t.Choose("支持 Bitwarden JSON、加密 JSON 和 Bitwarden CSV。导入会创建新条目。",
                        "Supports Bitwarden JSON, encrypted JSON, and Bitwarden CSV. Import adds new items.")),
                    HStack(8, IconButton(t.Choose("选择文件", "Choose file"), "\uE8B7", () => _ = Run(PickImport)).IsEnabled(!busy),
                        importFile is null ? null : Caption(Path.GetFileName(importFile)).VAlign(VerticalAlignment.Center)),
                    PasswordBox().Header(t.Choose("备份密码（仅加密文件）", "Backup password (encrypted files only)"))
                        .Ref(importPassword).CornerRadius(Radius).IsEnabled(!busy)
                        .Set(box => EnterToSubmit.Bind(box, () => _ = Run(Import))),
                    IconButton(t.Choose("导入", "Import"), "\uE898", () => _ = Run(Import)).AccentButton()
                        .IsEnabled(importFile is not null && !busy).HAlign(HorizontalAlignment.Left))) :
                Surface(VStack(10,
                    Subtitle(t.Choose("导出加密备份", "Export encrypted backup")),
                    Description(t.Choose("保存可用备份密码导入的 Bitwarden JSON。附件、回收站和组织条目不包含在备份中。",
                        "Save a Bitwarden JSON file that can be imported with the backup password. Attachments, trash, and organization items are excluded.")),
                    PasswordBox().Header(t.Choose("主密码", "Master password")).Ref(masterPassword).MaxLength(1024)
                        .CornerRadius(Radius).IsEnabled(!busy).Set(box => EnterToSubmit.Bind(box, () => _ = Run(Export))),
                    PasswordBox().Header(t.Choose("备份密码", "Backup password")).Ref(backupPassword).MaxLength(1024)
                        .CornerRadius(Radius).IsEnabled(!busy).Set(box => EnterToSubmit.Bind(box, () => _ = Run(Export))),
                    PasswordBox().Header(t.Choose("确认备份密码", "Confirm backup password")).Ref(confirmPassword).MaxLength(1024)
                        .CornerRadius(Radius).IsEnabled(!busy).Set(box => EnterToSubmit.Bind(box, () => _ = Run(Export))),
                    IconButton(t.Choose("导出加密备份", "Export encrypted backup"), "\uE896", () => _ = Run(Export)).AccentButton()
                        .IsEnabled(!busy).HAlign(HorizontalAlignment.Left))))
                .MaxWidth(720).Padding(24));
        }
    }
}
