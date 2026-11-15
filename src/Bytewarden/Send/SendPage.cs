using System.Security.Cryptography;
using Bytewarden.Core;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Reactor.Hooks;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.Windows.Storage.Pickers;
using static Bytewarden.UiStyle;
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
                            ? t.Get("Send.InvalidSendInput")
                            : error is BitwardenException { Problem: BitwardenProblem.UnsupportedSignIn }
                                ? t.Get("Send.RecipientVerificationUnavailable")
                            : error is BitwardenException { Problem: BitwardenProblem.SessionExpired }
                                ? SignInError(t, error)
                                : t.Get("Send.SendOperationFailed"),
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
                TimePicker(time, changeTime).AutomationName(t.Get("Send.Time")).IsEnabled(!busy));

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
                    props.Notify(t.Get("Send.SendSaved"), InfoBarSeverity.Success);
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
                props.Notify(t.Get("Send.SendCreated"), InfoBarSeverity.Success);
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
                props.Notify(t.Get("Send.SendLinkRevoked"), InfoBarSeverity.Success);
            }

            var form = creating ? Surface(VStack(12,
                Subtitle(editing is null ? t.Get("Send.CreateSend") : t.Get("Send.EditSend")),
                ComboBox(editing?.Type == 2
                    ? new[] { t.Get("Send.Text"), t.Get("Send.File"), t.Get("Send.VaultItem") }
                    : [t.Get("Send.Text"), t.Get("Send.File")], type,
                    selected => { if (selected is 0 or 1) setType(selected); })
                    .Header(t.Get("Common.Type")).IsEnabled(!busy && editing is null).CornerRadius(Radius),
                TextBox(name, setName, header: t.Get("Common.Name")).Ref(nameInput)
                    .Set(control => { control.MaxLength = 200; EnterToSubmit.Bind(control, () => _ = Run(Save)); }).CornerRadius(Radius).IsEnabled(!busy),
                type == 0 ? VStack(8,
                    TextBox(text, setText, header: t.Get("Send.TextToShare")).Ref(textInput)
                        .Set(control => { control.AcceptsReturn = true; control.TextWrapping = TextWrapping.Wrap; control.MaxLength = 700; EnterToSubmit.Bind(control, () => _ = Run(Save)); })
                        .MinHeight(88).CornerRadius(Radius).IsEnabled(!busy),
                    CheckBox(hideText, setHideText, t.Get("Send.HideTextByDefault")).IsEnabled(!busy))
                    : type == 2
                        ? Description(t.Get("Send.RecipientsSeeTheItemAsItWasWhenShared"))
                        : VStack(8, editing is null ? IconButton(t.Get("Send.ChooseFile"), "\uE8B7", () => _ = Run(Pick)).IsEnabled(!busy) : null,
                            Description(file is null ? t.Get("Send.UpTo500MBWhenAllowedByTheServer")
                                : Path.GetFileName(file))),
                ComboBox([t.Get("Common.OneHour"), t.Get("Send.OneDay"), t.Get("Send.TwoDays"),
                        t.Get("Send.ThreeDays"), t.Get("Send.SevenDays"), t.Get("Send.ThirtyDays"), t.Get("Send.Custom")],
                    duration, selected => { if (selected >= 0 && selected <= Lifetimes.Length) setDuration(selected); })
                    .Header(t.Get("Send.DeleteAfter")).IsEnabled(!busy).CornerRadius(Radius),
                duration == Lifetimes.Length ? DateAndTime(deleteDate, setDeleteDate, deleteTime, setDeleteTime,
                    t.Get("Send.DeletionDate")) : null,
                Description(t.Get("Send.ASendCanBeKeptForUpTo31Days")),
                ComboBox([t.Get("Send.Never"), t.Get("Common.OneHour"), t.Get("Send.OneDay"),
                        t.Get("Send.TwoDays"), t.Get("Send.ThreeDays"), t.Get("Send.SevenDays"),
                        t.Get("Send.ThirtyDays"), t.Get("Send.Custom")],
                    expiration, selected => { if (selected >= 0 && selected <= Lifetimes.Length + 1) setExpiration(selected); })
                    .Header(t.Get("Send.ExpiresAfter")).IsEnabled(!busy).CornerRadius(Radius),
                expiration == Lifetimes.Length + 1 ? DateAndTime(expireDate, setExpireDate, expireTime, setExpireTime,
                    t.Get("Send.ExpirationDate")) : null,
                Description(t.Get("Send.ExpirationHint")),
                type == 2
                    ? Description(t.Get("Send.VerifiedRecipientsHint"))
                    : ComboBox([t.Get("Send.AnyoneWithTheLink"), t.Get("Send.SpecificPeople"),
                            t.Get("Send.AnyoneWithAPassword")], audience,
                        next => { if (next is >= 0 and <= 2) setAudience(next); })
                        .Header(t.Get("Send.WhoCanView")).CornerRadius(Radius).IsEnabled(!busy),
                audience == 1 ? TextBox(recipients, setRecipients, header: t.Get("Sharing.RecipientEmailsCommaSeparated")).Ref(recipientsInput)
                    .Set(control => { control.MaxLength = 2500; EnterToSubmit.Bind(control, () => _ = Run(Save)); }).CornerRadius(Radius).IsEnabled(!busy) : null,
                audience == 2 ? VStack(6,
                    PasswordBox().Header(editing?.Audience == SendAudience.Password
                        ? t.Get("Send.NewAccessPassword") : t.Get("Send.AccessPassword"))
                        .Ref(password).MaxLength(256).CornerRadius(Radius)
                        .Set(control => EnterToSubmit.Bind(control, () => _ = Run(Save))).IsEnabled(!busy),
                    editing?.Audience == SendAudience.Password
                        ? Description(t.Get("Send.LeaveBlankToKeepTheCurrentPassword")) : null) : null,
                TextBox(views, setViews, header: t.Get("Send.MaximumViewsOptional")).Ref(viewsInput)
                    .Set(control => { control.MaxLength = 9; EnterToSubmit.Bind(control, () => _ = Run(Save)); }).CornerRadius(Radius).IsEnabled(!busy),
                CheckBox(hideEmail, setHideEmail, t.Get("Send.HideMyEmailFromRecipients")).IsEnabled(!busy),
                TextBox(privateNote, setPrivateNote, header: t.Get("Send.PrivateNote")).Ref(noteInput)
                    .Set(control => { control.AcceptsReturn = true; control.TextWrapping = TextWrapping.Wrap; control.MaxLength = 700; EnterToSubmit.Bind(control, () => _ = Run(Save)); })
                    .MinHeight(64).CornerRadius(Radius).IsEnabled(!busy),
                CheckBox(disabled, setDisabled, t.Get("Send.DeactivateThisSend")).IsEnabled(!busy),
                HStack(8, IconButton(editing is null ? t.Get("Send.Create") : t.Get("Common.Save"), "\uE74E", () => _ = Run(Save))
                        .AccentButton().IsEnabled(!busy && !string.IsNullOrWhiteSpace(name)),
                    Button(t.Get("Common.Cancel"), CloseEditor)
                        .AutomationName(t.Get("Common.Cancel"))
                        .CornerRadius(Radius).IsEnabled(!busy)))) : null;

            var rows = (entries ?? []).Where(entry => (filter == 0 || entry.Type == filter - 1)
                && entry.Name.Contains(search.Trim(), StringComparison.CurrentCultureIgnoreCase)).Select(entry =>
            {
                var typeName = entry.Type switch
                {
                    0 => t.Get("Send.Text"),
                    1 => t.Get("Send.File"),
                    _ => t.Get("Send.VaultItem"),
                };
                var date = entry.DeletesAt?.ToLocalTime().ToString("g");
                return Surface(VStack(8, BodyStrong(entry.Name).TextWrapping(),
                    Description(t.Format("Send.ViewCount", typeName, entry.Views)),
                    entry.Disabled ? Description(t.Get("Send.Deactivated"))
                        : entry.Inactive ? Description(t.Get("Send.Inactive")) : null,
                    date is null ? null : Description(t.Format("Send.DeletesAt", date)),
                    entry.ExpiresAt is not { } expiry ? null : Description(t.Format("Send.ExpiresAt", expiry.ToLocalTime())),
                    string.IsNullOrWhiteSpace(entry.PrivateNote) ? null :
                        Expander(t.Get("Send.PrivateNote"), Description(entry.PrivateNote)),
                    deleting == entry.Id
                        ? HStack(8, Button(t.Get("Send.ConfirmRevoke"), () => _ = Run(token => Delete(entry.Id, token)))
                            .AutomationName(t.Get("Send.ConfirmRevoke"))
                            .CornerRadius(Radius).IsEnabled(!busy),
                            Button(t.Get("Common.Cancel"), () => confirmDelete(null))
                                .AutomationName(t.Get("Common.Cancel")).CornerRadius(Radius).IsEnabled(!busy))
                        : HStack(8, IconButton(t.Get("Sharing.CopyLink"), "\uE8C8", () => _ = Run(token => Copy(entry.Id, token)))
                            .IsEnabled(!busy && !entry.Inactive),
                            IconButton(t.Get("Common.Edit"), "\uE70F",
                                () => _ = Run(token => StartEdit(entry.Id, token))).IsEnabled(!busy && !creating),
                            IconButton(t.Get("Sharing.Revoke"), "\uE74D", () => confirmDelete(entry.Id)).IsEnabled(!busy))))
                    .WithKey(entry.Id.ToString("N"));
            }).ToArray();

            var page = ScrollView(VStack(16, HStack(12, Title(t.Get("Common.Send")), busy ? BusyRing() : null),
                HStack(8, IconButton(t.Get("Send.New"), "\uE710", StartNew).AccentButton().IsEnabled(!busy && !creating),
                    IconButton(t.Get("Common.Refresh"), "\uE72C", () => _ = Run(Load)).IsEnabled(!busy)),
                creating ? null : Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                    AutoSuggestBox(search, setSearch).PlaceholderText(t.Get("Send.SearchSends"))
                        .AutomationName(t.Get("Send.SearchSends")).QueryIcon(SymbolIcon("Find")).CornerRadius(Radius)
                        .Grid(row: 0, column: 0),
                    ComboBox([t.Get("Send.AllTypes"), t.Get("Send.Text"), t.Get("Send.File"),
                            t.Get("Send.VaultItem")], filter,
                        next => { if (next is >= 0 and <= 3) setFilter(next); }).AutomationName(t.Get("Send.SendType"))
                        .CornerRadius(Radius).Margin(8, 0, 0, 0).Grid(row: 0, column: 1)),
                form,
                entries is { Length: 0 } && !busy && !creating ? Description(t.Get("Send.NoSendsYet")) : null,
                VStack(10, rows)).MaxWidth(720).HAlign(HorizontalAlignment.Stretch).Padding(24));
            return Grid(columns: [GridSize.Star()], rows: [GridSize.Star()], page,
                !confirmingPublicAccess ? null : (ContentDialog(t.Get("Send.AllowAccessByLink"),
                    Description(t.Get("Send.LinkAudienceHint")),
                    t.Get("Send.SaveAndAllowAccess")).Closed(result =>
                    {
                        setConfirmingPublicAccess(false);
                        if (result == ContentDialogResult.Primary) _ = Run(token => SaveCore(token, publicAccessConfirmed: true));
                    }) with
                    {
                        IsOpen = true, DefaultButton = ContentDialogButton.Close,
                        CloseButtonText = t.Get("Common.Cancel"),
                    }).Set((Microsoft.UI.Xaml.Controls.ContentDialog dialog) =>
                    {
                        dialog.RequestedTheme = Props.Theme;
                        dialog.PrimaryButtonStyle = CriticalActionStyle.Value;
                    }));
        }
    }
}
