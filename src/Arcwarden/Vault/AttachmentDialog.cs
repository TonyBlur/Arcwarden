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

            async Task UploadFiles(IReadOnlyList<string> paths, CancellationToken cancellation)
            {
                var uploaded = 0;
                foreach (var path in paths)
                {
                    if (cancellation.IsCancellationRequested) break;
                    var name = Path.GetFileName(path);
                    if (Props.Session.ReadAttachments(Props.Item.Id).Any(attachment => attachment.Name == name))
                    {
                        Props.Notify(t.Get("Attachments.DuplicateAttachmentName"), InfoBarSeverity.Error);
                        continue;
                    }
                    using var progress = Track(name, cancellation);
                    await Props.Session.AddAttachmentAsync(Props.Item.Id, path, cancellation, progress);
                    uploaded++;
                }
                if (uploaded > 0 && !cancellation.IsCancellationRequested)
                {
                    await Props.Session.SyncAsync(cancellation);
                    Props.Notify(t.Get("Attachments.AttachmentUploaded"), InfoBarSeverity.Success);
                }
            }

            async Task Upload(CancellationToken cancellation)
            {
                var picker = new FileOpenPicker(window!.AppWindow.Id);
                picker.FileTypeFilter.Add("*");
                var files = await picker.PickMultipleFilesAsync();
                if (files is null || files.Count == 0 || cancellation.IsCancellationRequested) return;
                var paths = files.Select(file => file.Path).Where(path => !string.IsNullOrWhiteSpace(path)).ToArray();
                if (paths.Length > 0) await UploadFiles(paths, cancellation);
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

            var canEdit = Props.Item.CanEditAttachments && list is not null;
            var canUploadNow = canEdit && !busy && !Props.Session.IsOffline;
            var hasAttachments = list is { Count: > 0 };

            var itemHeader = Grid(columns: [GridSize.Auto, GridSize.Star()], rows: [GridSize.Auto],
                Border(Glyph(ItemGlyph(Props.Item.Type), 13).Foreground(Theme.SecondaryText))
                    .Width(24).Height(24).CornerRadius(6)
                    .Background(Theme.Ref("SubtleFillColorSecondaryBrush"))
                    .VAlign(VerticalAlignment.Center).Grid(row: 0, column: 0),
                Body(Props.Item.Name).Foreground(Theme.SecondaryText)
                    .TextTrimming(TextTrimming.CharacterEllipsis).ToolTip(Props.Item.Name)
                    .VAlign(VerticalAlignment.Center).Margin(8, 0, 0, 0).Grid(row: 0, column: 1));

            Element? offlineNotice = !Props.Session.IsOffline ? null : Border(Grid(
                    columns: [GridSize.Auto, GridSize.Star()], rows: [GridSize.Auto],
                    Glyph(AppIcons.Offline, 15).Foreground(Theme.Ref("SystemFillColorCautionBrush"))
                        .VAlign(VerticalAlignment.Center).Grid(row: 0, column: 0),
                    Caption(t.Get("Attachments.TransferNeedsConnection")).Foreground(Theme.SecondaryText)
                        .TextWrapping().VAlign(VerticalAlignment.Center).Margin(8, 0, 0, 0).Grid(row: 0, column: 1)))
                .Padding(12, 8).CornerRadius(Radius)
                .Background(Theme.Ref("CardBackgroundFillColorSecondaryBrush"))
                .WithBorder(Theme.Ref("CardStrokeColorDefaultBrush"));

            Element? transferCard = !busy ? null : Surface(
                transfer is { } current
                    ? FileTransferStatus.View(t, current.Value, current.Name)
                    : HStack(10, BusyRing(), Body(t.Get("Attachments.WorkingOnAttachment"))
                        .Foreground(Theme.SecondaryText).VAlign(VerticalAlignment.Center)), 12);

            Element? dropZone = !canEdit ? null : FileDropZone.Surface(
                hasAttachments
                    ? FileDropZone.CompactContent(
                        t.Get("Attachments.DropZoneCompactTitle"),
                        t.Get("Attachments.EncryptedHint"),
                        IconButton(t.Get("Attachments.AddAttachment"), AppIcons.Add, () => Run(Upload))
                            .AccentButton().IsEnabled(canUploadNow))
                    : FileDropZone.HeroContent(
                        t.Get("Attachments.DropZoneTitle"),
                        t.Get("Attachments.EncryptedHint"),
                        IconButton(t.Get("Attachments.BrowseFiles"), AppIcons.Add, () => Run(Upload))
                            .AccentButton().IsEnabled(canUploadNow)),
                () => canUploadNow,
                () => t.Get("Attachments.DropToAttach"),
                paths => { if (paths.Length > 0) Run(ct => UploadFiles(paths, ct)); },
                onClick: () => Run(Upload));

            Element? listSection = list is null
                ? Surface(Grid(columns: [GridSize.Auto, GridSize.Star()], rows: [GridSize.Auto],
                    Glyph(AppIcons.ErrorCircle, 16).Foreground(Theme.Ref("SystemFillColorCriticalBrush"))
                        .VAlign(VerticalAlignment.Center).Grid(row: 0, column: 0),
                    Body(t.Get("Attachments.AttachmentsCouldNotBeRead")).TextWrapping()
                        .VAlign(VerticalAlignment.Center).Margin(8, 0, 0, 0).Grid(row: 0, column: 1)), 12)
                : list.Count == 0
                    ? (canEdit ? null : Surface(VStack(8,
                        Glyph(AppIcons.Attach, 22).Foreground(Theme.SecondaryText).HAlign(HorizontalAlignment.Center),
                        Caption(t.Get("Attachments.NoAttachments")).Foreground(Theme.SecondaryText)
                            .HAlign(HorizontalAlignment.Center)).HAlign(HorizontalAlignment.Stretch), 20))
                    : VStack(8,
                        Caption(t.Format("Attachments.CountHeader", list.Count))
                            .Foreground(Theme.SecondaryText).Margin(2, 0, 0, 0),
                        FadeScrollList(VStack(6, list.Select(attachment => Surface(Grid(
                            columns: [GridSize.Auto, GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                            FileDropZone.FileIconBadge(attachment.Name).Grid(row: 0, column: 0),
                            VStack(2,
                                BodyStrong(attachment.Name).TextTrimming(TextTrimming.CharacterEllipsis)
                                    .ToolTip(attachment.Name),
                                string.IsNullOrWhiteSpace(attachment.Size) ? null
                                    : Caption(attachment.Size).Foreground(Theme.SecondaryText))
                                .VAlign(VerticalAlignment.Center).Margin(10, 0, 8, 0).Grid(row: 0, column: 1),
                            HStack(4,
                                ActionGlyph(t.Get("Attachments.DownloadAttachment"), AppIcons.Download,
                                    () => Run(ct => Download(attachment, ct)))
                                    .IsEnabled(!busy && !Props.Session.IsOffline),
                                Props.Item.CanDeleteAttachments
                                    ? DeleteButton(t, () => setConfirm(attachment), !busy, iconOnly: true) : null)
                                .VAlign(VerticalAlignment.Center).Grid(row: 0, column: 2)), 10)
                            .WithKey(attachment.Id)).ToArray()), maxHeight: 240));

            Element? confirmCard = confirm is null ? null : Border(VStack(10,
                    Grid(columns: [GridSize.Auto, GridSize.Star()], rows: [GridSize.Auto],
                        Glyph(AppIcons.Warning, 16).Foreground(Theme.Ref("SystemFillColorCriticalBrush"))
                            .VAlign(VerticalAlignment.Center).Grid(row: 0, column: 0),
                        Body(t.Format("Attachments.ConfirmPermanentDeletion", confirm.Name)).TextWrapping()
                            .VAlign(VerticalAlignment.Center).Margin(8, 0, 0, 0).Grid(row: 0, column: 1)),
                    HStack(8,
                        Button(t.Get("Common.Cancel"), () => setConfirm(null))
                            .CornerRadius(Radius).AutomationName(t.Get("Common.Cancel")),
                        DeleteButton(t, () => Run(ct => Remove(confirm, ct)), !busy))
                        .HAlign(HorizontalAlignment.Right)))
                .Padding(12).CornerRadius(Radius)
                .Background(Theme.Ref("CardBackgroundFillColorDefaultBrush"))
                .WithBorder(Theme.Ref("SystemFillColorCriticalBrush"));

            var content = VStack(14,
                itemHeader,
                offlineNotice,
                transferCard,
                dropZone,
                listSection,
                confirmCard);

            return DialogChrome.Create(t, t.Get("Common.Attachments"), content, Props.Theme, preferredWidth: 392)
                .Closed(_ => Props.Close());
        }
    }
}
