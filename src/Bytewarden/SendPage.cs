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
    private sealed record SendProps(UiText Text, VaultSession Session, Action<string> Copy, Action<string, InfoBarSeverity> Notify);

    private sealed class SendPage : Component<SendProps>
    {
        private static readonly TimeSpan[] Lifetimes = [TimeSpan.FromHours(1), TimeSpan.FromDays(1),
            TimeSpan.FromDays(7), TimeSpan.FromDays(30)];

        public override Element Render()
        {
            var props = Props;
            var t = props.Text;
            var window = UseWindow();
            var (entries, setEntries) = UseState<SendEntry[]?>(null);
            var (busy, setBusy) = UseState(false);
            var (creating, setCreating) = UseState(false);
            var (deleting, confirmDelete) = UseState<Guid?>(null);
            var (name, setName) = UseState("");
            var (text, setText) = UseState("");
            var (file, setFile) = UseState<string?>(null);
            var (type, setType) = UseState(0);
            var (duration, setDuration) = UseState(2);
            var (views, setViews) = UseState("");
            var (hideText, setHideText) = UseState(false);
            var (hideEmail, setHideEmail) = UseState(true);
            var (audience, setAudience) = UseState(0);
            var (recipients, setRecipients) = UseState("");
            var (privateNote, setPrivateNote) = UseState("");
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
            });

            async Task Run(Func<CancellationToken, Task> operation)
            {
                if (pending.Current || lifetime.Current is not { } source) return;
                var cancellation = source.Token;
                pending.Current = true;
                setBusy(true);
                try { await operation(cancellation); }
                catch (Exception error) when (error is SendInputException or BitwardenException or CryptographicException
                    or HttpRequestException or IOException or UnauthorizedAccessException or FormatException or OperationCanceledException
                    or System.Runtime.InteropServices.COMException)
                {
                    if (!cancellation.IsCancellationRequested)
                        props.Notify(error is SendInputException
                            ? t.Choose("请检查填写的内容、访问设置和文件大小。", "Check the content, access settings, and file size.")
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
                setName(""); setText(""); setFile(null); setType(0); setDuration(2); setViews("");
                setHideText(false); setHideEmail(true); confirmDelete(null); setCreating(true);
                setAudience(0); setRecipients(""); setPrivateNote("");
            }

            async Task Pick(CancellationToken cancellation)
            {
                if (window is null) return;
                var picker = new FileOpenPicker(window.AppWindow.Id);
                picker.FileTypeFilter.Add("*");
                if (await picker.PickSingleFileAsync() is { } result && !cancellation.IsCancellationRequested)
                    setFile(result.Path);
            }

            async Task Create(CancellationToken cancellation)
            {
                int? max = null;
                if (views.Length != 0)
                {
                    if (!int.TryParse(views, out var count) || count <= 0) throw new SendInputException();
                    max = count;
                }
                if (type == 1 && file is null) throw new SendInputException();
                var accessPassword = audience == 2 ? password.Current?.Password ?? "" : "";
                if (audience == 2 && accessPassword.Length == 0) throw new SendInputException();
                var draft = new SendDraft(name, text, type == 1 ? file : null, Lifetimes[duration], accessPassword,
                    max, hideText, hideEmail, audience == 1 ? recipients : null, privateNote);
                var created = await props.Session.CreateSendAsync(draft, cancellation);
                if (cancellation.IsCancellationRequested) return;
                setEntries([created, .. (entries ?? [])]);
                setText(""); setFile(null); setPrivateNote(""); setRecipients(""); setCreating(false);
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
                Subtitle(t.Choose("创建 Send", "Create Send")),
                ComboBox([t.Choose("文本", "Text"), t.Choose("文件", "File")], type,
                    selected => { if (selected is 0 or 1) setType(selected); })
                    .Header(t.Choose("类型", "Type")).IsEnabled(!busy).CornerRadius(Radius),
                TextBox(name, setName, header: t.Choose("名称", "Name"))
                    .Set(control => { control.MaxLength = 200; EnterToSubmit.Bind(control, () => _ = Run(Create)); }).CornerRadius(Radius).IsEnabled(!busy),
                type == 0 ? VStack(8,
                    TextBox(text, setText, header: t.Choose("分享文本", "Text to share"))
                        .Set(control => { control.AcceptsReturn = true; control.TextWrapping = TextWrapping.Wrap; control.MaxLength = 700; EnterToSubmit.Bind(control, () => _ = Run(Create)); })
                        .MinHeight(88).CornerRadius(Radius).IsEnabled(!busy),
                    CheckBox(hideText, setHideText, t.Choose("默认隐藏正文", "Hide text by default")).IsEnabled(!busy))
                    : VStack(8, IconButton(t.Choose("选择文件", "Choose file"), "\uE8B7", () => _ = Run(Pick)).IsEnabled(!busy),
                        Description(file is null ? t.Choose("最大 500 MB，需要服务器允许文件 Send。", "Up to 500 MB when allowed by the server.")
                            : Path.GetFileName(file))),
                ComboBox([t.Choose("1 小时", "1 hour"), t.Choose("1 天", "1 day"), t.Choose("7 天", "7 days"), t.Choose("30 天", "30 days")],
                    duration, selected => { if (selected >= 0 && selected < Lifetimes.Length) setDuration(selected); })
                    .Header(t.Choose("自动删除时间", "Delete after")).IsEnabled(!busy).CornerRadius(Radius),
                ComboBox([t.Choose("拥有链接的任何人", "Anyone with the link"), t.Choose("指定的人员", "Specific people"),
                        t.Choose("拥有访问密码的任何人", "Anyone with a password")], audience,
                    next => { if (next is >= 0 and <= 2) setAudience(next); })
                    .Header(t.Choose("谁可以查看", "Who can view")).CornerRadius(Radius).IsEnabled(!busy),
                audience == 1 ? TextBox(recipients, setRecipients, header: t.Choose("接收者邮箱（逗号分隔）", "Recipient emails (comma separated)"))
                    .Set(control => { control.MaxLength = 2500; EnterToSubmit.Bind(control, () => _ = Run(Create)); }).CornerRadius(Radius).IsEnabled(!busy) : null,
                audience == 2 ? PasswordBox().Header(t.Choose("访问密码", "Access password")).Ref(password)
                    .MaxLength(256).CornerRadius(Radius).Set(control => EnterToSubmit.Bind(control, () => _ = Run(Create))).IsEnabled(!busy) : null,
                TextBox(views, setViews, header: t.Choose("访问次数上限（可选）", "Maximum views (optional)"))
                    .Set(control => { control.MaxLength = 9; EnterToSubmit.Bind(control, () => _ = Run(Create)); }).CornerRadius(Radius).IsEnabled(!busy),
                CheckBox(hideEmail, setHideEmail, t.Choose("对接收者隐藏我的邮箱", "Hide my email from recipients")).IsEnabled(!busy),
                TextBox(privateNote, setPrivateNote, header: t.Choose("私密备注", "Private note"))
                    .Set(control => { control.AcceptsReturn = true; control.TextWrapping = TextWrapping.Wrap; control.MaxLength = 700; EnterToSubmit.Bind(control, () => _ = Run(Create)); })
                    .MinHeight(64).CornerRadius(Radius).IsEnabled(!busy),
                HStack(8, IconButton(t.Choose("创建", "Create"), "\uE710", () => _ = Run(Create)).AccentButton().IsEnabled(!busy),
                    Button(t.Choose("取消", "Cancel"), () => { setText(""); setFile(null); setCreating(false); })
                        .AutomationName(t.Choose("取消", "Cancel"))
                        .CornerRadius(Radius).IsEnabled(!busy)))) : null;

            var rows = (entries ?? []).Select(entry =>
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
                    date is null ? null : Description(entry.Inactive ? t.Choose("已失效", "Inactive")
                        : t.Choose($"删除时间 {date}", $"Deletes {date}")),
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
                            IconButton(t.Choose("撤销", "Revoke"), "\uE74D", () => confirmDelete(entry.Id)).IsEnabled(!busy))))
                    .WithKey(entry.Id.ToString("N"));
            }).ToArray();

            return ScrollView(VStack(16, HStack(12, Title("Send"), busy ? BusyRing() : null),
                HStack(8, IconButton(t.Choose("新建", "New"), "\uE710", StartNew).AccentButton().IsEnabled(!busy && !creating),
                    IconButton(t.Choose("刷新", "Refresh"), "\uE72C", () => _ = Run(Load)).IsEnabled(!busy)),
                form,
                entries is { Length: 0 } && !busy && !creating ? Description(t.Choose("还没有 Send。", "No Sends yet.")) : null,
                VStack(10, rows)).MaxWidth(720).HAlign(HorizontalAlignment.Stretch).Padding(24));
        }
    }
}
