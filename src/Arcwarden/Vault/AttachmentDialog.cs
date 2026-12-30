using System.Security.Cryptography;
using Arcwarden.Core;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Reactor.Hooks;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.Windows.Storage.Pickers;
using static Arcwarden.UiStyle;
using static Microsoft.UI.Reactor.Factories;

namespace Arcwarden;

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
            var (transfer, setTransfer) = UseState<(string Name, FileTransferProgress Value)?>(null);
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
                        Props.Notify(t.Get("Attachments.AttachmentOperationFailed"),
                            InfoBarSeverity.Error);
                }
                catch (Exception error)
                {
                    CrashGuard.Record(error, "AttachmentDialog.Run");
                    if (!request.IsCancellationRequested)
                        Props.Notify(t.Get("Attachments.AttachmentOperationFailed"), InfoBarSeverity.Error);
                }
                finally
                {
                    pending.Current = null;
                    if (!request.IsCancellationRequested)
                    {
                        setTransfer(null);
                        setBusy(false);
                    }
                }
            }

            async Task UploadFile(string path, CancellationToken cancellation)
            {
                if (Props.Session.ReadAttachments(Props.Item.Id).Any(attachment => attachment.Name == Path.GetFileName(path)))
                {
                    Props.Notify(t.Get("Attachments.DuplicateAttachmentName"), InfoBarSeverity.Error);
                    return;
                }
                var name = Path.GetFileName(path);
                using var progress = Track(name, cancellation);
                await Props.Session.AddAttachmentAsync(Props.Item.Id, path, cancellation, progress);
                await Props.Session.SyncAsync(cancellation);
                Props.Notify(t.Get("Attachments.AttachmentUploaded"), InfoBarSeverity.Success);
            }

            async Task Upload(CancellationToken cancellation)
            {
                var picker = new FileOpenPicker(window!.AppWindow.Id);
                picker.FileTypeFilter.Add("*");
                if (await picker.PickSingleFileAsync() is not { } file || cancellation.IsCancellationRequested) return;
                await UploadFile(file.Path, cancellation);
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
                picker.FileTypeChoices.Add(t.Get("Attachments.Attachment"), [ext]);
                if (await picker.PickSaveFileAsync() is not { } target || cancellation.IsCancellationRequested) return;
                var temp = $"{target.Path}.{Guid.NewGuid():N}.tmp";
                using var progress = Track(attachment.Name, cancellation);
                try
                {
                    await using (var output = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None,
                        65536, FileOptions.Asynchronous))
                        await Props.Session.DownloadAttachmentAsync(Props.Item.Id, attachment.Id, output, cancellation, progress);
                    cancellation.ThrowIfCancellationRequested();
                    if (!Props.Session.IsUnlocked) throw new BitwardenException(BitwardenProblem.SessionExpired);
                    File.Move(temp, target.Path, overwrite: true);
                    Props.Notify(t.Get("Attachments.AttachmentSaved"), InfoBarSeverity.Success);
                }
                finally
                {
                    try { File.Delete(temp); }
                    catch (Exception error) when (error is IOException or UnauthorizedAccessException) { }
                }
            }

            FileTransferObserver Track(string name, CancellationToken cancellation) =>
                new(window!.NativeWindow.DispatcherQueue, cancellation, value => setTransfer((name, value)));

            async Task Remove(VaultAttachment attachment, CancellationToken cancellation)
            {
                setConfirm(null);
                await Props.Session.RemoveAttachmentAsync(Props.Item.Id, attachment.Id, cancellation);
                await Props.Session.SyncAsync(cancellation);
                Props.Notify(t.Get("Attachments.AttachmentDeleted"), InfoBarSeverity.Success);
            }

            var content = VStack(12, Description(Props.Item.Name),
                !Props.Session.IsOffline ? null : Description(t.Get("Attachments.TransferNeedsConnection")),
                !busy ? null : transfer is { } current
                    ? FileTransferStatus.View(t, current.Value, current.Name)
                    : HStack(8, BusyRing(), Description(t.Get("Attachments.WorkingOnAttachment"))),
                Props.Item.CanEditAttachments && list is not null
                    ? Border(VStack(6,
                        IconButton(t.Get("Attachments.AddAttachment"), AppIcons.Add, () => Run(Upload)).IsEnabled(!busy),
                        Caption(t.Get("Attachments.DropFilesHint")).Foreground(Theme.SecondaryText)))
                        .Padding(10).CornerRadius(Radius)
                        .Background(Theme.Ref("CardBackgroundFillColorSecondaryBrush"))
                        .WithBorder(Theme.Ref("CardStrokeColorDefaultBrush"))
                        .Set(control => FileDropZone.Attach(control,
                            () => Props.Item.CanEditAttachments && list is not null && !busy && !Props.Session.IsOffline,
                            () => t.Get("Attachments.DropToAttach"),
                            paths => { if (paths.Length > 0) Run(ct => UploadFile(paths[0], ct)); })) : null,
                list is null ? Description(t.Get("Attachments.AttachmentsCouldNotBeRead")) :
                list.Count == 0 ? Description(t.Get("Attachments.NoAttachments")) :
                ScrollView(VStack(8, list.Select(attachment => (Element)Grid(
                    columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                    VStack(2, Body(attachment.Name).TextWrapping(), Description(attachment.Size ?? "")).Grid(row: 0, column: 0),
                    HStack(4,
                        ActionGlyph(t.Get("Attachments.DownloadAttachment"), AppIcons.Download, () => Run(ct => Download(attachment, ct)))
                            .IsEnabled(!busy && !Props.Session.IsOffline),
                        Props.Item.CanDeleteAttachments ? DeleteButton(t, () => setConfirm(attachment), !busy, iconOnly: true) : null)
                        .VAlign(VerticalAlignment.Center).Grid(row: 0, column: 1))).ToArray())).MaxHeight(300),
                confirm is null ? null : Surface(VStack(8,
                    Body(t.Format("Attachments.ConfirmPermanentDeletion", confirm.Name)).TextWrapping(),
                    HStack(8, Button(t.Get("Common.Cancel"), () => setConfirm(null)).AutomationName(t.Get("Common.Cancel")),
                        DeleteButton(t, () => Run(ct => Remove(confirm, ct)), !busy)))));
            return DialogChrome.Create(t, t.Get("Common.Attachments"), content, Props.Theme)
                .Closed(_ => Props.Close());
        }
    }
}
