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
    private sealed record SendProps(UiText Text, VaultSession Session, Action<string> Copy, Action<string, InfoBarSeverity> Notify,
        ElementTheme Theme);

    private sealed class SendPage : Component<SendProps>
    {
        private static readonly TimeSpan[] Lifetimes = [TimeSpan.FromHours(1), TimeSpan.FromDays(1), TimeSpan.FromDays(2),
            TimeSpan.FromDays(3), TimeSpan.FromDays(7), TimeSpan.FromDays(30)];

        public override Element Render()
        {
            var props = Props;
            var t = props.Text;
            var window = UseWindow();
            var (entries, setEntries) = UseState<SendEntry[]?>(null);
            var (busy, setBusy) = UseState(false);
            var (creating, setCreating) = UseState(false);
            var (editing, setEditing) = UseState<SendEditDraft?>(null);
            var (confirmingPublicAccess, setConfirmingPublicAccess) = UseState(false);
            var (deleting, confirmDelete) = UseState<Guid?>(null);
            var (name, setName) = UseState("");
            var (text, setText) = UseState("");
            var (file, setFile) = UseState<string?>(null);
            var (type, setType) = UseState(0);
            var (duration, setDuration) = UseState(4);
            var (expiration, setExpiration) = UseState(0);
            var (deleteDate, setDeleteDate) = UseState(DateTimeOffset.Now.AddDays(7));
            var (deleteTime, setDeleteTime) = UseState(DateTime.Now.TimeOfDay);
            var (expireDate, setExpireDate) = UseState(DateTimeOffset.Now.AddDays(1));
            var (expireTime, setExpireTime) = UseState(DateTime.Now.TimeOfDay);
            var (disabled, setDisabled) = UseState(false);
            var (search, setSearch) = UseState("");
            var (filter, setFilter) = UseState(0);
            var (views, setViews) = UseState("");
            var (hideText, setHideText) = UseState(false);
            var (hideEmail, setHideEmail) = UseState(true);
            var (audience, setAudience) = UseState(0);
            var (recipients, setRecipients) = UseState("");
            var (privateNote, setPrivateNote) = UseState("");
            var nameInput = this.UseElementRef<TextBox>();
            var textInput = this.UseElementRef<TextBox>();
            var recipientsInput = this.UseElementRef<TextBox>();
            var viewsInput = this.UseElementRef<TextBox>();
            var noteInput = this.UseElementRef<TextBox>();
            var password = this.UseElementRef<PasswordBox>();
            var lifetime = UseRef<CancellationTokenSource?>(null);
            var pending = UseRef(false);

            UseEffect(() =>
            {
                var source = new CancellationTokenSource();
                lifetime.Current = source;
                _ = Run(Load);
                return () =>
                {
                    lifetime.Current = null;
                    source.Cancel();
                    source.Dispose();
                };
            }, []);

            async Task Run(Func<CancellationToken, Task> operation)
            {
                if (pending.Current || lifetime.Current is not { } source) return;
                var cancellation = source.Token;
                pending.Current = true;
                setBusy(true);
                try { await operation(cancellation); }
                catch (Exception error) when (error is SendInputException or VaultInputException or BitwardenException or CryptographicException
                    or HttpRequestException or IOException or UnauthorizedAccessException or FormatException or OperationCanceledException
                    or System.Runtime.InteropServices.COMException)
                {
                    if (!cancellation.IsCancellationRequested)
                        props.Notify(error is SendInputException
                            ? t.Choose("请检查内容、访问设置和日期（到期时间不可晚于删除时间，最多保留 31 天）。项目可能已被其他客户端修改，请刷新后重试。",
                                "Check the content, access settings, and dates (expiration cannot follow deletion; maximum 31 days). If another client edited this Send, refresh and try again.")
                            : error is BitwardenException { Problem: BitwardenProblem.UnsupportedSignIn }
                                ? t.Choose("服务器无法验证指定接收人。请检查服务器版本和账户权限。", "The server cannot verify designated recipients. Check the server version and account permissions.")
                            : error is BitwardenException { Problem: BitwardenProblem.SessionExpired }
                                ? SignInError(t, error)
                                : t.Choose("Send 操作失败。请检查服务器、账户权限或磁盘空间。", "The Send operation failed. Check your server, account permissions, or disk space."),
                            InfoBarSeverity.Error);
                }
                finally
                {
                    pending.Current = false;
                    if (!cancellation.IsCancellationRequested) setBusy(false);
                }
            }

            async Task Load(CancellationToken cancellation)
            {
                var current = await props.Session.ListSendsAsync(cancellation);
                if (!cancellation.IsCancellationRequested) setEntries(current);
            }

            void StartNew()
            {
                setEditing(null); setName(""); setText(""); setFile(null); setType(0); setDuration(4); setViews("");
                setExpiration(0); setDisabled(false);
                setHideText(false); setHideEmail(true); confirmDelete(null); setCreating(true);
                setAudience(0); setRecipients(""); setPrivateNote("");
            }

            async Task StartEdit(Guid id, CancellationToken cancellation)
            {
                var draft = await props.Session.ReadSendDraftAsync(id, cancellation);
                if (cancellation.IsCancellationRequested) return;
                setEditing(draft); setName(draft.Name); setText(draft.Text); setType(draft.Type);
                setFile(draft.FileName); setViews(draft.MaxViews?.ToString() ?? "");
                setHideText(draft.HideText); setHideEmail(draft.HideEmail); setDisabled(draft.Disabled);
                setPrivateNote(draft.PrivateNote ?? ""); setRecipients(draft.Recipients ?? "");
                setAudience(draft.Audience switch { SendAudience.Email => 1, SendAudience.Password => 2, _ => 0 });
                setDuration(Lifetimes.Length); setDeleteDate(draft.DeletesAt.ToLocalTime());
                setDeleteTime(draft.DeletesAt.ToLocalTime().TimeOfDay);
                setExpiration(draft.ExpiresAt is null ? 0 : Lifetimes.Length + 1);
                if (draft.ExpiresAt is { } expires)
                {
                    setExpireDate(expires.ToLocalTime()); setExpireTime(expires.ToLocalTime().TimeOfDay);
                }
                confirmDelete(null); setCreating(true);
            }

            void CloseEditor()
            {
                setCreating(false); setEditing(null); setText(""); setFile(null); setPrivateNote(""); setRecipients("");
                if (password.Current is { } box) box.Password = "";
            }

            static DateTimeOffset CombineDate(DateTimeOffset date, TimeSpan time) =>
                new(DateTime.SpecifyKind(date.Date + time, DateTimeKind.Local));

            Element DateAndTime(DateTimeOffset date, Action<DateTimeOffset> changeDate, TimeSpan time,
                Action<TimeSpan> changeTime, string label) => HStack(8,
                DatePicker(date, changeDate).AutomationName(label).IsEnabled(!busy),
                TimePicker(time, changeTime).AutomationName(t.Choose("时间", "Time")).IsEnabled(!busy));

            async Task Pick(CancellationToken cancellation)
            {
                if (window is null) return;
                var picker = new FileOpenPicker(window.AppWindow.Id);
                picker.FileTypeFilter.Add("*");
                if (await picker.PickSingleFileAsync() is { } result && !cancellation.IsCancellationRequested)
                    setFile(result.Path);
            }

            Task Save(CancellationToken cancellation) => SaveCore(cancellation, publicAccessConfirmed: false);

            async Task SaveCore(CancellationToken cancellation, bool publicAccessConfirmed)
            {
                var sendName = nameInput.Current?.Text ?? name;
                var sendText = textInput.Current?.Text ?? text;
                var sendNote = noteInput.Current?.Text ?? privateNote;
                var sendRecipients = recipientsInput.Current?.Text ?? recipients;
                var maxViews = viewsInput.Current?.Text ?? views;
                int? max = null;
                if (maxViews.Length != 0)
                {
                    if (!int.TryParse(maxViews, out var count) || count <= 0) throw new SendInputException();
                    max = count;
                }
                var now = DateTimeOffset.UtcNow;
                var deletion = duration == Lifetimes.Length ? CombineDate(deleteDate, deleteTime) : now + Lifetimes[duration];
                DateTimeOffset? expires = expiration == 0 ? null : expiration == Lifetimes.Length + 1
                    ? CombineDate(expireDate, expireTime) : now + Lifetimes[expiration - 1];
                var chosenAudience = audience switch { 1 => SendAudience.Email, 2 => SendAudience.Password, _ => SendAudience.Anyone };
                var accessPassword = chosenAudience == SendAudience.Password ? password.Current?.Password ?? "" : "";
                if (editing is { } original)
                {
                    if (chosenAudience == SendAudience.Anyone && original.Audience != SendAudience.Anyone && !publicAccessConfirmed)
                    {
                        setConfirmingPublicAccess(true);
                        return;
                    }
                    var updated = await props.Session.UpdateSendAsync(original with
                    {
                        Name = sendName, Text = sendText, DeletesAt = deletion, ExpiresAt = expires, MaxViews = max,
                        HideText = hideText, HideEmail = hideEmail, Disabled = disabled,
                        PrivateNote = sendNote,
                    }, new SendAccessUpdate(chosenAudience, chosenAudience == SendAudience.Email ? sendRecipients : null,
                        accessPassword), cancellation);
                    if (cancellation.IsCancellationRequested) return;
                    setEntries((entries ?? []).Select(entry => entry.Id == updated.Id ? updated : entry).ToArray());
                    CloseEditor();
                    props.Notify(t.Choose("Send 已保存。", "Send saved."), InfoBarSeverity.Success);
                    return;
                }
                if (type == 1 && file is null) throw new SendInputException();
                if (audience == 2 && accessPassword.Length == 0) throw new SendInputException();
                var draft = new SendDraft(sendName, sendText, type == 1 ? file : null, deletion - now, accessPassword,
                    max, hideText, hideEmail, audience == 1 ? sendRecipients : null, sendNote, deletion, expires, disabled);
                var created = await props.Session.CreateSendAsync(draft, cancellation);
                if (cancellation.IsCancellationRequested) return;
                setEntries([created, .. (entries ?? [])]);
                CloseEditor();
                props.Notify(t.Choose("已创建 Send。", "Send created."), InfoBarSeverity.Success);
            }

            async Task Copy(Guid id, CancellationToken cancellation)
            {
                var link = await props.Session.SendLinkAsync(id, cancellation);
                if (!cancellation.IsCancellationRequested) props.Copy(link);
            }

            async Task Delete(Guid id, CancellationToken cancellation)
            {
                await props.Session.DeleteSendAsync(id, cancellation);
                if (cancellation.IsCancellationRequested) return;
                confirmDelete(null);
                setEntries(entries?.Where(entry => entry.Id != id).ToArray());
                props.Notify(t.Choose("已撤销 Send 链接。", "Send link revoked."), InfoBarSeverity.Success);
            }

            var form = creating ? Surface(VStack(12,
                Subtitle(editing is null ? t.Choose("创建 Send", "Create Send") : t.Choose("编辑 Send", "Edit Send")),
                ComboBox(editing?.Type == 2
                    ? new[] { t.Choose("文本", "Text"), t.Choose("文件", "File"), t.Choose("密码库项目", "Vault item") }
                    : [t.Choose("文本", "Text"), t.Choose("文件", "File")], type,
                    selected => { if (selected is 0 or 1) setType(selected); })
                    .Header(t.Choose("类型", "Type")).IsEnabled(!busy && editing is null).CornerRadius(Radius),
                TextBox(name, setName, header: t.Choose("名称", "Name")).Ref(nameInput)
                    .Set(control => { control.MaxLength = 200; EnterToSubmit.Bind(control, () => _ = Run(Save)); }).CornerRadius(Radius).IsEnabled(!busy),
                type == 0 ? VStack(8,
                    TextBox(text, setText, header: t.Choose("分享文本", "Text to share")).Ref(textInput)
                        .Set(control => { control.AcceptsReturn = true; control.TextWrapping = TextWrapping.Wrap; control.MaxLength = 700; EnterToSubmit.Bind(control, () => _ = Run(Save)); })
                        .MinHeight(88).CornerRadius(Radius).IsEnabled(!busy),
                    CheckBox(hideText, setHideText, t.Choose("默认隐藏正文", "Hide text by default")).IsEnabled(!busy))
                    : type == 2
                        ? Description(t.Choose("接收者查看的是分享时的项目副本。", "Recipients see the item as it was when shared."))
                        : VStack(8, editing is null ? IconButton(t.Choose("选择文件", "Choose file"), "\uE8B7", () => _ = Run(Pick)).IsEnabled(!busy) : null,
                            Description(file is null ? t.Choose("最大 500 MB，需要服务器允许文件 Send。", "Up to 500 MB when allowed by the server.")
                                : Path.GetFileName(file))),
                ComboBox([t.Choose("1 小时", "1 hour"), t.Choose("1 天", "1 day"), t.Choose("2 天", "2 days"),
                        t.Choose("3 天", "3 days"), t.Choose("7 天", "7 days"), t.Choose("30 天", "30 days"), t.Choose("自定义", "Custom")],
                    duration, selected => { if (selected >= 0 && selected <= Lifetimes.Length) setDuration(selected); })
                    .Header(t.Choose("自动删除时间", "Delete after")).IsEnabled(!busy).CornerRadius(Radius),
                duration == Lifetimes.Length ? DateAndTime(deleteDate, setDeleteDate, deleteTime, setDeleteTime,
                    t.Choose("自动删除日期", "Deletion date")) : null,
                Description(t.Choose("最多保留 31 天。", "A Send can be kept for up to 31 days.")),
                ComboBox([t.Choose("从不", "Never"), t.Choose("1 小时", "1 hour"), t.Choose("1 天", "1 day"),
                        t.Choose("2 天", "2 days"), t.Choose("3 天", "3 days"), t.Choose("7 天", "7 days"),
                        t.Choose("30 天", "30 days"), t.Choose("自定义", "Custom")],
                    expiration, selected => { if (selected >= 0 && selected <= Lifetimes.Length + 1) setExpiration(selected); })
                    .Header(t.Choose("到期时间", "Expires after")).IsEnabled(!busy).CornerRadius(Radius),
                expiration == Lifetimes.Length + 1 ? DateAndTime(expireDate, setExpireDate, expireTime, setExpireTime,
                    t.Choose("到期日期", "Expiration date")) : null,
                Description(t.Choose("到期后链接不可访问，内容会保留到自动删除时间。", "The link becomes inaccessible at expiration; content remains until deletion.")),
                type == 2
                    ? Description(t.Choose("只有验证邮箱的指定人员可以查看。", "Only the specified recipients can view this item after verifying their email."))
                    : ComboBox([t.Choose("拥有链接的任何人", "Anyone with the link"), t.Choose("指定的人员", "Specific people"),
                            t.Choose("拥有访问密码的任何人", "Anyone with a password")], audience,
                        next => { if (next is >= 0 and <= 2) setAudience(next); })
                        .Header(t.Choose("谁可以查看", "Who can view")).CornerRadius(Radius).IsEnabled(!busy),
                audience == 1 ? TextBox(recipients, setRecipients, header: t.Choose("接收者邮箱（逗号分隔）", "Recipient emails (comma separated)")).Ref(recipientsInput)
                    .Set(control => { control.MaxLength = 2500; EnterToSubmit.Bind(control, () => _ = Run(Save)); }).CornerRadius(Radius).IsEnabled(!busy) : null,
                audience == 2 ? VStack(6,
                    PasswordBox().Header(editing?.Audience == SendAudience.Password
                        ? t.Choose("新访问密码", "New access password") : t.Choose("访问密码", "Access password"))
                        .Ref(password).MaxLength(256).CornerRadius(Radius)
                        .Set(control => EnterToSubmit.Bind(control, () => _ = Run(Save))).IsEnabled(!busy),
                    editing?.Audience == SendAudience.Password
                        ? Description(t.Choose("留空以保留当前密码。", "Leave blank to keep the current password.")) : null) : null,
                TextBox(views, setViews, header: t.Choose("访问次数上限（可选）", "Maximum views (optional)")).Ref(viewsInput)
                    .Set(control => { control.MaxLength = 9; EnterToSubmit.Bind(control, () => _ = Run(Save)); }).CornerRadius(Radius).IsEnabled(!busy),
                CheckBox(hideEmail, setHideEmail, t.Choose("对接收者隐藏我的邮箱", "Hide my email from recipients")).IsEnabled(!busy),
                TextBox(privateNote, setPrivateNote, header: t.Choose("私密备注", "Private note")).Ref(noteInput)
                    .Set(control => { control.AcceptsReturn = true; control.TextWrapping = TextWrapping.Wrap; control.MaxLength = 700; EnterToSubmit.Bind(control, () => _ = Run(Save)); })
                    .MinHeight(64).CornerRadius(Radius).IsEnabled(!busy),
                CheckBox(disabled, setDisabled, t.Choose("停用此 Send", "Deactivate this Send")).IsEnabled(!busy),
                HStack(8, IconButton(editing is null ? t.Choose("创建", "Create") : t.Choose("保存", "Save"), "\uE74E", () => _ = Run(Save))
                        .AccentButton().IsEnabled(!busy && !string.IsNullOrWhiteSpace(name)),
                    Button(t.Choose("取消", "Cancel"), CloseEditor)
                        .AutomationName(t.Choose("取消", "Cancel"))
                        .CornerRadius(Radius).IsEnabled(!busy)))) : null;

            var rows = (entries ?? []).Where(entry => (filter == 0 || entry.Type == filter - 1)
                && entry.Name.Contains(search.Trim(), StringComparison.CurrentCultureIgnoreCase)).Select(entry =>
            {
                var typeName = entry.Type switch
                {
                    0 => t.Choose("文本", "Text"),
                    1 => t.Choose("文件", "File"),
                    _ => t.Choose("密码库项目", "Vault item"),
                };
                var date = entry.DeletesAt?.ToLocalTime().ToString("g");
                return Surface(VStack(8, BodyStrong(entry.Name).TextWrapping(),
                    Description(t.Choose($"{typeName} · 已访问 {entry.Views} 次", $"{typeName} · {entry.Views} views")),
                    entry.Disabled ? Description(t.Choose("已停用", "Deactivated"))
                        : entry.Inactive ? Description(t.Choose("已失效", "Inactive")) : null,
                    date is null ? null : Description(t.Choose($"删除时间 {date}", $"Deletes {date}")),
                    entry.ExpiresAt is not { } expiry ? null : Description(t.Choose($"到期时间 {expiry.ToLocalTime():g}", $"Expires {expiry.ToLocalTime():g}")),
                    string.IsNullOrWhiteSpace(entry.PrivateNote) ? null :
                        Expander(t.Choose("私密备注", "Private note"), Description(entry.PrivateNote)),
                    deleting == entry.Id
                        ? HStack(8, Button(t.Choose("确认撤销链接", "Confirm revoke"), () => _ = Run(token => Delete(entry.Id, token)))
                            .AutomationName(t.Choose("确认撤销链接", "Confirm revoke"))
                            .CornerRadius(Radius).IsEnabled(!busy),
                            Button(t.Choose("取消", "Cancel"), () => confirmDelete(null))
                                .AutomationName(t.Choose("取消", "Cancel")).CornerRadius(Radius).IsEnabled(!busy))
                        : HStack(8, IconButton(t.Choose("复制链接", "Copy link"), "\uE8C8", () => _ = Run(token => Copy(entry.Id, token)))
                            .IsEnabled(!busy && !entry.Inactive),
                            IconButton(t.Choose("编辑", "Edit"), "\uE70F",
                                () => _ = Run(token => StartEdit(entry.Id, token))).IsEnabled(!busy && !creating),
                            IconButton(t.Choose("撤销", "Revoke"), "\uE74D", () => confirmDelete(entry.Id)).IsEnabled(!busy))))
                    .WithKey(entry.Id.ToString("N"));
            }).ToArray();

            var page = ScrollView(VStack(16, HStack(12, Title("Send"), busy ? BusyRing() : null),
                HStack(8, IconButton(t.Choose("新建", "New"), "\uE710", StartNew).AccentButton().IsEnabled(!busy && !creating),
                    IconButton(t.Choose("刷新", "Refresh"), "\uE72C", () => _ = Run(Load)).IsEnabled(!busy)),
                creating ? null : Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                    AutoSuggestBox(search, setSearch).PlaceholderText(t.Choose("搜索 Send", "Search Sends"))
                        .AutomationName(t.Choose("搜索 Send", "Search Sends")).QueryIcon(SymbolIcon("Find")).CornerRadius(Radius)
                        .Grid(row: 0, column: 0),
                    ComboBox([t.Choose("全部类型", "All types"), t.Choose("文本", "Text"), t.Choose("文件", "File"),
                            t.Choose("密码库项目", "Vault item")], filter,
                        next => { if (next is >= 0 and <= 3) setFilter(next); }).AutomationName(t.Choose("Send 类型", "Send type"))
                        .CornerRadius(Radius).Margin(8, 0, 0, 0).Grid(row: 0, column: 1)),
                form,
                entries is { Length: 0 } && !busy && !creating ? Description(t.Choose("还没有 Send。", "No Sends yet.")) : null,
                VStack(10, rows)).MaxWidth(720).HAlign(HorizontalAlignment.Stretch).Padding(24));
            return Grid(columns: [GridSize.Star()], rows: [GridSize.Star()], page,
                !confirmingPublicAccess ? null : (ContentDialog(t.Choose("允许通过链接访问", "Allow access by link"),
                    Description(t.Choose("保存后，任何拥有链接的人都可以查看此 Send。", "After saving, anyone with the link can view this Send.")),
                    t.Choose("保存并允许访问", "Save and allow access")).Closed(result =>
                    {
                        setConfirmingPublicAccess(false);
                        if (result == ContentDialogResult.Primary) _ = Run(token => SaveCore(token, publicAccessConfirmed: true));
                    }) with
                    {
                        IsOpen = true, DefaultButton = ContentDialogButton.Close,
                        CloseButtonText = t.Choose("取消", "Cancel"),
                    }).Set((Microsoft.UI.Xaml.Controls.ContentDialog dialog) =>
                    {
                        dialog.RequestedTheme = Props.Theme;
                        dialog.PrimaryButtonStyle = CriticalActionStyle.Value;
                    }));
        }
    }
}
