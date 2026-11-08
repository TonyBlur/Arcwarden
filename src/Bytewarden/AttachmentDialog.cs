using System.Security.Cryptography;
using Bytewarden.Core;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Reactor.Hooks;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.Windows.Storage.Pickers;
using static Microsoft.UI.Reactor.Factories;

namespace Bytewarden;

internal sealed partial class VaultWindow
{
    private sealed record AttachmentProps(UiText Text, VaultSession Session, VaultItem Item, Action Close,
        Action<string, InfoBarSeverity> Notify, ElementTheme Theme);

    private sealed class AttachmentDialog : Component<AttachmentProps>
    {
        public override Element Render()
        {
            var t = Props.Text;
            var window = UseWindow();
            var (busy, setBusy) = UseState(false);
            var (confirm, setConfirm) = UseState<VaultAttachment?>(null);
            var pending = UseRef<CancellationTokenSource?>(null);
            UseEffect(() => () => pending.Current?.Cancel(), []);
            var list = UseMemo(Read, Props.Session.Revision);

            IReadOnlyList<VaultAttachment>? Read()
            {
                try { return Props.Session.ReadAttachments(Props.Item.Id); }
                catch (Exception error) when (error is VaultInputException or BitwardenException or CryptographicException or FormatException)
                { return null; }
            }

            async void Run(Func<CancellationToken, Task> operation)
            {
                if (window is null || pending.Current is not null || !Props.Session.IsUnlocked) return;
                using var request = new CancellationTokenSource();
                pending.Current = request;
                setBusy(true);
                try { await operation(request.Token); }
                catch (Exception error) when (error is VaultInputException or SendInputException or BitwardenException
                    or HttpRequestException or IOException or UnauthorizedAccessException or CryptographicException or FormatException
                    or InvalidOperationException or OperationCanceledException or System.Runtime.InteropServices.COMException)
                {
                    if (!request.IsCancellationRequested)
                        Props.Notify(t.Choose("附件操作失败。请检查权限、磁盘空间和连接。", "Attachment operation failed. Check permissions, free disk space, and connection."),
                            InfoBarSeverity.Error);
                }
                finally
                {
                    pending.Current = null;
                    if (!request.IsCancellationRequested) setBusy(false);
                }
            }

            async Task Upload(CancellationToken cancellation)
            {
                var picker = new FileOpenPicker(window!.AppWindow.Id);
                picker.FileTypeFilter.Add("*");
                if (await picker.PickSingleFileAsync() is not { } file || cancellation.IsCancellationRequested) return;
                if (Props.Session.ReadAttachments(Props.Item.Id).Any(attachment => attachment.Name == Path.GetFileName(file.Path)))
                {
                    Props.Notify(t.Choose("已存在同名附件，请重命名后重试。", "An attachment with this name already exists. Rename the file and try again."), InfoBarSeverity.Error);
                    return;
                }
                await Props.Session.AddAttachmentAsync(Props.Item.Id, file.Path, cancellation);
                await Props.Session.SyncAsync(cancellation);
                Props.Notify(t.Choose("附件已上传。", "Attachment uploaded."), InfoBarSeverity.Success);
            }

            async Task Download(VaultAttachment attachment, CancellationToken cancellation)
            {
                var name = string.Concat(Path.GetFileName(attachment.Name).Select(c =>
                    Path.GetInvalidFileNameChars().Contains(c) ? '_' : c));
                var ext = Path.GetExtension(name);
                if (ext.Length is < 2 or > 24 || ext[1..].Any(c => !char.IsAsciiLetterOrDigit(c))) ext = ".bin";
                var picker = new FileSavePicker(window!.AppWindow.Id)
                {
                    SuggestedFileName = string.IsNullOrWhiteSpace(name) ? "attachment" : Path.GetFileNameWithoutExtension(name),
                };
                picker.FileTypeChoices.Add(t.Choose("附件", "Attachment"), [ext]);
                if (await picker.PickSaveFileAsync() is not { } target || cancellation.IsCancellationRequested) return;
                var temp = $"{target.Path}.{Guid.NewGuid():N}.tmp";
                try
                {
                    await using (var output = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None,
                        65536, FileOptions.Asynchronous))
                        await Props.Session.DownloadAttachmentAsync(Props.Item.Id, attachment.Id, output, cancellation);
                    cancellation.ThrowIfCancellationRequested();
                    File.Move(temp, target.Path, overwrite: true);
                    Props.Notify(t.Choose("附件已保存。", "Attachment saved."), InfoBarSeverity.Success);
                }
                finally
                {
                    try { File.Delete(temp); }
                    catch (Exception error) when (error is IOException or UnauthorizedAccessException) { }
                }
            }

            async Task Remove(VaultAttachment attachment, CancellationToken cancellation)
            {
                setConfirm(null);
                await Props.Session.RemoveAttachmentAsync(Props.Item.Id, attachment.Id, cancellation);
                await Props.Session.SyncAsync(cancellation);
                Props.Notify(t.Choose("附件已删除。", "Attachment deleted."), InfoBarSeverity.Success);
            }

            var content = VStack(12, Description(Props.Item.Name),
                !Props.Session.IsOffline ? null : Description(t.Choose("附件传输需要连接服务器。", "Attachment transfers need a server connection.")),
                !busy ? null : HStack(8, BusyRing(), Description(t.Choose("正在处理附件…", "Working on attachment…"))),
                Props.Item.CanEditAttachments && list is not null
                    ? IconButton(t.Choose("添加附件", "Add attachment"), "\uE710", () => Run(Upload)).IsEnabled(!busy) : null,
                list is null ? Description(t.Choose("无法读取附件。", "Attachments could not be read.")) :
                list.Count == 0 ? Description(t.Choose("暂无附件。", "No attachments.")) :
                ScrollView(VStack(8, list.Select(attachment => (Element)Grid(
                    columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                    VStack(2, Body(attachment.Name).TextWrapping(), Description(attachment.Size ?? "")).Grid(row: 0, column: 0),
                    HStack(4,
                        ActionGlyph(t.Choose("下载附件", "Download attachment"), "\uE896", () => Run(ct => Download(attachment, ct)))
                            .IsEnabled(!busy && !Props.Session.IsOffline),
                        Props.Item.CanDeleteAttachments ? DeleteButton(t, () => setConfirm(attachment), !busy, iconOnly: true) : null)
                        .VAlign(VerticalAlignment.Center).Grid(row: 0, column: 1))).ToArray())).MaxHeight(300),
                confirm is null ? null : Surface(VStack(8,
                    Body(t.Choose($"永久删除附件「{confirm.Name}」？", $"Permanently delete “{confirm.Name}”?")).TextWrapping(),
                    HStack(8, Button(t.Choose("取消", "Cancel"), () => setConfirm(null)).AutomationName(t.Choose("取消", "Cancel")),
                        DeleteButton(t, () => Run(ct => Remove(confirm, ct)), !busy)))));
            return (ContentDialog(t.Choose("附件", "Attachments"), content, "").Closed(_ => Props.Close()) with
            {
                IsOpen = true,
                CloseButtonText = t.Choose("关闭", "Close"),
            }).Set((Microsoft.UI.Xaml.Controls.ContentDialog dialog) => dialog.RequestedTheme = Props.Theme);
        }
    }
}
