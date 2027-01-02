using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using Arcwarden.Core;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Reactor.Hooks;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media.Animation;
using Microsoft.Windows.Storage.Pickers;
using static Arcwarden.UiStyle;
using static Microsoft.UI.Reactor.Factories;

namespace Arcwarden;

internal sealed partial class VaultWindow
{
    private sealed record SendProps(UiText Text, VaultSession Session, Action<string> Copy, Action<string, InfoBarSeverity> Notify,
        ElementTheme Theme, SendRestrictions Restrictions, int ServerRevision, PageScrollPosition ScrollPosition,
        Action RefreshVault, Action Reconnect, bool Syncing);

    private sealed class SendPage : Component<SendProps>
    {
        private static readonly TimeSpan[] Lifetimes = [TimeSpan.FromHours(1), TimeSpan.FromDays(1), TimeSpan.FromDays(2),
            TimeSpan.FromDays(3), TimeSpan.FromDays(7), TimeSpan.FromDays(30)];

        private static readonly TimeSpan SearchDebounce = TimeSpan.FromMilliseconds(100);
        private static readonly ConditionalWeakTable<ComboBox, object> LockedCombos = new();

        private static void LockComboBoxWidth(ComboBox combo)
        {
            if (LockedCombos.TryGetValue(combo, out _)) return;
            LockedCombos.Add(combo, new object());
            combo.DropDownOpened += (_, _) =>
            {
                if (combo.ActualWidth > combo.MinWidth) combo.MinWidth = combo.ActualWidth;
            };
        }
        private sealed record SearchResult(VaultSession.SendList List, string Query, int? Type, SendEntry[] Entries);

        public override Element Render()
        {
            var props = Props;
            var t = props.Text;
            var window = UseWindow();
            var (list, setList) = UseState<VaultSession.SendList?>(null);
            var (searchResult, setSearchResult) = UseState<SearchResult?>(null);
            var (busy, setBusy) = UseState(false);
            var (creating, setCreating) = UseState(false);
            var (editing, setEditing) = UseState<SendEditDraft?>(null);
            var (viewingCached, setViewingCached) = UseState(false);
            var (confirmingPublicAccess, setConfirmingPublicAccess) = UseState(false);
            var (deleting, confirmDelete) = UseState<Guid?>(null);
            var (qrSend, setQrSend) = UseState<(string Name, string Link)?>(null);
            var (name, setName) = UseState("");
            var (text, setText) = UseState("");
            var (file, setFile) = UseState<string?>(null);
            var (transfer, setTransfer) = UseState<FileTransferProgress?>(null);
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
            var formRef = this.UseElementRef<Border>();
            var formMotion = UseRef<PanelMotion.AnimationHandle?>(null);
            var formClosing = UseRef(false);
            var lifetime = UseRef<CancellationTokenSource?>(null);
            var pending = UseRef(false);
            var offline = props.Session.IsOffline;
            var loadedFrom = (props.ServerRevision, props.Session.LastSynced, offline);
            var observedServerRevision = UseRef(loadedFrom);
            var restrictions = props.Restrictions;
            var creatableTypes = new[] { 0, 1 }.Where(restrictions.AllowsType).ToArray();
            var formType = editing?.Type ?? (restrictions.AllowsType(type) ? type : creatableTypes.FirstOrDefault());
            var readOnly = offline || viewingCached || !restrictions.AllowsType(formType);
            var audienceChoices = new[] { SendAudience.Anyone, SendAudience.Email, SendAudience.Password }
                .Where(restrictions.AllowsAudience).ToArray();
            var requestedAudience = (SendAudience)audience;
            var chosenAudience = formType == 2 ? SendAudience.Email
                : readOnly || restrictions.AllowsAudience(requestedAudience) ? requestedAudience : audienceChoices[0];
            var policyHours = restrictions.DeletionHours;
            var query = search.Trim();
            int? selectedType = filter == 0 ? null : filter - 1;
            var ready = searchResult is { } result && ReferenceEquals(list, result.List)
                && result.Query == query && result.Type == selectedType ? result : null;
            var searching = query.Length > 0 && list?.Entries.Length > 0 && ready is null;

            UseEffect(() =>
            {
                if (!searching || list is null) return () => { };
                var dispatcher = DispatcherQueue.GetForCurrentThread();
                var source = new CancellationTokenSource();
                var cancellation = source.Token;
                _ = FindAsync();
                return () =>
                {
                    source.Cancel();
                    source.Dispose();
                };

                async Task FindAsync()
                {
                    try
                    {
                        await Task.Delay(SearchDebounce, cancellation).ConfigureAwait(false);
                        var matches = await list.SearchAsync(query, selectedType, cancellation).ConfigureAwait(false);
                        if (cancellation.IsCancellationRequested) return;
                        dispatcher?.TryEnqueue(() =>
                        {
                            if (props.Session.IsUnlocked && !cancellation.IsCancellationRequested)
                                setSearchResult(new(list, query, selectedType, matches));
                        });
                    }
                    catch (OperationCanceledException) when (cancellation.IsCancellationRequested) { }
                    catch (BitwardenException error) when (error.Problem == BitwardenProblem.SessionExpired) { }
                }
            }, list ?? (object)"no-send-list", query, filter);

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

            UseEffect(() =>
            {
                if (!busy && !pending.Current && editing is null && !creating
                    && observedServerRevision.Current != loadedFrom)
                {
                    observedServerRevision.Current = loadedFrom;
                    _ = Run(Load);
                }
            }, loadedFrom, busy, editing is null, creating);

            UseEffect(() =>
            {
                if (!creating)
                {
                    formMotion.Current?.Stop();
                    formMotion.Current = null;
                    formClosing.Current = false;
                }
                return () =>
                {
                    formMotion.Current?.Stop();
                    formMotion.Current = null;
                    formClosing.Current = false;
                    PanelMotion.Reset(formRef.Current);
                };
            }, creating, editing?.Id);

            UseEffect(() =>
            {
                if (!offline) return;
                confirmDelete(null);
                setConfirmingPublicAccess(false);
                if (creating && editing is null) CloseEditor();
            }, offline);

            async Task Run(Func<CancellationToken, Task> operation)
            {
                if (pending.Current || lifetime.Current is not { } source) return;
                var cancellation = source.Token;
                var wasOffline = props.Session.IsOffline;
                pending.Current = true;
                setBusy(true);
                try { await operation(cancellation); }
                catch (Exception error) when (error is SendInputException or SendPolicyException or VaultInputException or BitwardenException or CryptographicException
                    or HttpRequestException or IOException or UnauthorizedAccessException or FormatException or OperationCanceledException
                    or System.Runtime.InteropServices.COMException)
                {
                    if (!cancellation.IsCancellationRequested)
                        props.Notify(error switch
                        {
                            SendPolicyException => t.Get("Send.PolicyRejected"),
                            SendInputException => t.Get("Send.InvalidSendInput"),
                            BitwardenException { Problem: BitwardenProblem.UnsupportedSignIn } => t.Get("Send.RecipientVerificationUnavailable"),
                            BitwardenException { Problem: BitwardenProblem.SessionExpired } => SignInError(t, error),
                            _ => t.Get("Send.SendOperationFailed"),
                        }, InfoBarSeverity.Error);
                }
                catch (Exception error)
                {
                    CrashGuard.Record(error, "SendPage.Run");
                    if (!cancellation.IsCancellationRequested)
                        props.Notify(t.Get("Send.SendOperationFailed"), InfoBarSeverity.Error);
                }
                finally
                {
                    pending.Current = false;
                    if (!cancellation.IsCancellationRequested)
                    {
                        setTransfer(null);
                        setBusy(false);
                        if (props.Session.IsOffline != wasOffline) props.RefreshVault();
                    }
                }
            }

            async Task Load(CancellationToken cancellation)
            {
                var current = await props.Session.LoadSendListAsync(cancellation);
                if (!cancellation.IsCancellationRequested) ReplaceList(current);
            }

            void ReplaceList(VaultSession.SendList? next)
            {
                setSearchResult(null);
                setList(next);
            }

            void StartNew()
            {
                if (props.Session.IsOffline || creatableTypes.Length == 0) return;
                setQrSend(null);
                setEditing(null); setName(""); setText(""); setFile(null); setType(creatableTypes[0]); setDuration(4); setViews("");
                setExpiration(0); setDisabled(false);
                setHideText(false); setHideEmail(restrictions.CanHideEmail); confirmDelete(null); setCreating(true);
                setAudience((int)(restrictions.RequiredAudience ?? SendAudience.Anyone)); setRecipients(""); setPrivateNote("");
            }

            async Task StartEdit(Guid id, CancellationToken cancellation)
            {
                var draft = await props.Session.ReadSendDraftAsync(id, cancellation);
                if (cancellation.IsCancellationRequested) return;
                setQrSend(null);
                setViewingCached(props.Session.IsOffline);
                setEditing(draft); setName(draft.Name); setText(draft.Text); setType(draft.Type);
                setFile(draft.FileName); setViews(draft.MaxViews?.ToString() ?? "");
                setHideText(draft.HideText); setHideEmail(draft.HideEmail); setDisabled(draft.Disabled);
                setPrivateNote(draft.PrivateNote ?? ""); setRecipients(draft.Recipients ?? "");
                setAudience((int)draft.Audience);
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
                formMotion.Current?.Stop();
                formMotion.Current = null;
                formClosing.Current = false;
                setCreating(false); setEditing(null); setViewingCached(false);
                setText(""); setFile(null); setPrivateNote(""); setRecipients("");
                if (password.Current is { } box) box.Password = "";
            }

            void RequestCloseEditor()
            {
                if (formClosing.Current && formMotion.Current is { IsActive: true }) return;
                if (formRef.Current is not { IsLoaded: true } panel)
                {
                    CloseEditor();
                    return;
                }
                formClosing.Current = true;
                formMotion.Current?.Stop();
                formMotion.Current = PanelMotion.Play(panel, showing: false, horizontal: false, CloseEditor);
            }

            string TypeLabel(int kind) => t.Get(kind switch { 0 => "Send.Text", 1 => "Send.File", _ => "Send.VaultItem" });

            string AudienceLabel(SendAudience value) => t.Get(value switch
            {
                SendAudience.Email => "Send.SpecificPeople",
                SendAudience.Password => "Send.AnyoneWithAPassword",
                _ => "Send.AnyoneWithTheLink",
            });

            string PolicyLifetime(int hours) => hours % 24 == 0
                ? hours == 24 ? t.Get("Sharing.LifetimeDaysOne") : t.Format("Sharing.LifetimeDays", hours / 24)
                : hours == 1 ? t.Get("Sharing.LifetimeHoursOne") : t.Format("Sharing.LifetimeHours", hours);

            static DateTimeOffset CombineDate(DateTimeOffset date, TimeSpan time) =>
                new(DateTime.SpecifyKind(date.Date + time, DateTimeKind.Local));

            Element DateAndTime(DateTimeOffset date, Action<DateTimeOffset> changeDate, TimeSpan time,
                Action<TimeSpan> changeTime, string label) => WrapActions(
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
                if (readOnly || props.Session.IsOffline) return;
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
                var deletion = policyHours is { } hours ? editing?.DeletesAt ?? now.AddHours(hours)
                    : duration == Lifetimes.Length ? CombineDate(deleteDate, deleteTime) : now + Lifetimes[duration];
                DateTimeOffset? expires = expiration == 0 ? null : expiration == Lifetimes.Length + 1
                    ? CombineDate(expireDate, expireTime) : now + Lifetimes[expiration - 1];
                var shouldHideEmail = hideEmail && restrictions.CanHideEmail;
                var accessPassword = chosenAudience == SendAudience.Password ? password.Current?.Password ?? "" : "";
                if (editing is { } original)
                {
                    if (chosenAudience == SendAudience.Anyone && original.Audience != SendAudience.Anyone && !publicAccessConfirmed)
                    {
                        setConfirmingPublicAccess(true);
                        return;
                    }
                    var updated = await props.Session.UpdateSendRecordAsync(original with
                    {
                        Name = sendName, Text = sendText, DeletesAt = deletion, ExpiresAt = expires, MaxViews = max,
                        HideText = hideText, HideEmail = shouldHideEmail, Disabled = disabled,
                        PrivateNote = sendNote,
                    }, new SendAccessUpdate(chosenAudience, chosenAudience == SendAudience.Email ? sendRecipients : null,
                        accessPassword), cancellation);
                    if (cancellation.IsCancellationRequested) return;
                    ReplaceList(list?.With(updated) ?? props.Session.NewSendList(updated));
                    CloseEditor();
                    props.Notify(t.Get("Send.SendSaved"), InfoBarSeverity.Success);
                    return;
                }
                if (formType == 1 && file is null) throw new SendInputException();
                if (chosenAudience == SendAudience.Password && accessPassword.Length == 0) throw new SendInputException();
                var draft = new SendDraft(sendName, sendText, formType == 1 ? file : null, deletion - now, accessPassword,
                    max, hideText, shouldHideEmail, chosenAudience == SendAudience.Email ? sendRecipients : null,
                    sendNote, deletion, expires, disabled);
                using var progress = draft.FilePath is null || window is null ? null
                    : new FileTransferObserver(window.NativeWindow.DispatcherQueue, cancellation, value => setTransfer(value));
                var created = await props.Session.CreateSendRecordAsync(draft, cancellation, progress);
                if (cancellation.IsCancellationRequested) return;
                ReplaceList(list?.With(created) ?? props.Session.NewSendList(created));
                CloseEditor();
                props.Notify(t.Get("Send.SendCreated"), InfoBarSeverity.Success);
            }

            async Task Copy(Guid id, CancellationToken cancellation)
            {
                var link = await props.Session.SendLinkAsync(id, cancellation);
                if (!cancellation.IsCancellationRequested) props.Copy(link);
            }

            async Task ShowQr(SendEntry entry, CancellationToken cancellation)
            {
                if (creating || confirmingPublicAccess) return;
                var link = await props.Session.SendLinkAsync(entry.Id, cancellation);
                if (cancellation.IsCancellationRequested || creating || confirmingPublicAccess) return;
                if (window?.NativeWindow.Content is FrameworkElement { XamlRoot: { } root }
                    && Microsoft.UI.Xaml.Media.VisualTreeHelper.GetOpenPopupsForXamlRoot(root).Any(popup => popup.Child is ContentDialog))
                    return;
                setQrSend((entry.Name, link));
            }

            async Task Delete(Guid id, CancellationToken cancellation)
            {
                await props.Session.DeleteSendAsync(id, cancellation);
                if (cancellation.IsCancellationRequested) return;
                confirmDelete(null);
                ReplaceList(list?.Without(id));
                props.Notify(t.Get("Send.SendLinkRevoked"), InfoBarSeverity.Success);
            }

            Element ViewSend(SendEditDraft draft) => Surface(VStack(10,
                Subtitle(t.Get("Send.ViewSend")),
                Description(t.Get(offline || viewingCached ? "Send.CachedView" : "Send.PolicyReadOnly")).TextWrapping(),
                BodyStrong(draft.Name).TextWrapping(),
                Description(TypeLabel(draft.Type)),
                draft.Type == 0 ? VStack(4, BodyStrong(t.Get("Send.TextToShare")),
                    Description(draft.Text).TextWrapping().Set(control => control.IsTextSelectionEnabled = true))
                    : draft.FileName is { } fileName ? Description(fileName).TextWrapping() : null,
                Description(t.Format("Send.DeletesAt", draft.DeletesAt.ToLocalTime().ToString("g"))),
                draft.ExpiresAt is { } expiry ? Description(t.Format("Send.ExpiresAt", expiry.ToLocalTime())) : null,
                Description(t.Format("Send.PolicyAudience", AudienceLabel(draft.Audience))).TextWrapping(),
                string.IsNullOrWhiteSpace(draft.Recipients) ? null : Description(draft.Recipients).TextWrapping(),
                string.IsNullOrWhiteSpace(draft.PrivateNote) ? null : Expander(t.Get("Send.PrivateNote"), Description(draft.PrivateNote).TextWrapping()).WholeCardHover(),
                Button(t.Get("Common.Close"), RequestCloseEditor).AutomationName(t.Get("Common.Close")).CornerRadius(Radius)));

            var form = !creating || offline && editing is null ? null : readOnly && editing is { } viewed ? ViewSend(viewed) : Surface(VStack(12,
                Subtitle(t.Get(editing is null ? "Send.CreateSend" : "Send.EditSend")),
                editing is null
                    ? ComboBox(creatableTypes.Select(TypeLabel).ToArray(), Array.IndexOf(creatableTypes, formType),
                        selected => { if ((uint)selected < (uint)creatableTypes.Length) setType(creatableTypes[selected]); })
                        .Header(t.Get("Common.Type")).AutomationName(t.Get("Common.Type")).IsEnabled(!busy && creatableTypes.Length > 1).CornerRadius(Radius)
                    : Description(TypeLabel(formType)),
                TextBox(name, setName, header: t.Get("Common.Name")).AutomationName(t.Get("Common.Name")).Ref(nameInput)
                    .Set(control => { control.MaxLength = 200; EnterToSubmit.Bind(control, () => _ = Run(Save)); }).CornerRadius(Radius).IsEnabled(!busy),
                formType == 0 ? VStack(8,
                    TextBox(text, setText, header: t.Get("Send.TextToShare")).AutomationName(t.Get("Send.TextToShare")).Ref(textInput)
                        .Set(control => { control.AcceptsReturn = true; control.TextWrapping = TextWrapping.Wrap; control.MaxLength = 700; EnterToSubmit.Bind(control, () => _ = Run(Save)); })
                        .MinHeight(88).CornerRadius(Radius).IsEnabled(!busy),
                    CheckBox(hideText, setHideText, t.Get("Send.HideTextByDefault")).IsEnabled(!busy))
                    : formType == 2
                        ? Description(t.Get("Send.RecipientsSeeTheItemAsItWasWhenShared"))
                        : editing is not null
                            ? Surface(Grid(columns: [GridSize.Auto, GridSize.Star()], rows: [GridSize.Auto],
                                FileDropZone.FileIconBadge(file).Grid(row: 0, column: 0),
                                BodyStrong(file is null ? t.Get("Send.UpTo500MBWhenAllowedByTheServer") : Path.GetFileName(file))
                                    .TextTrimming(TextTrimming.CharacterEllipsis)
                                    .VAlign(VerticalAlignment.Center).Margin(10, 0, 0, 0).Grid(row: 0, column: 1)), 10)
                            : FileDropZone.Surface(
                                file is null
                                    ? FileDropZone.HeroContent(
                                        t.Get("Send.DropZoneTitle"),
                                        t.Get("Send.UpTo500MBWhenAllowedByTheServer"),
                                        IconButton(t.Get("Send.ChooseFile"), AppIcons.Add, () => _ = Run(Pick)).IsEnabled(!busy))
                                    : FileDropZone.CompactContent(
                                        Path.GetFileName(file),
                                        t.Get("Send.DropFileHint"),
                                        IconButton(t.Get("Send.ReplaceFile"), AppIcons.Folder, () => _ = Run(Pick)).IsEnabled(!busy),
                                        iconGlyph: FileDropZone.FileIconFor(file)),
                                () => creating && editing is null && formType == 1 && !busy && !readOnly,
                                () => t.Get("Send.DropFileCaption"),
                                paths => { if (paths.Length > 0) setFile(paths[0]); },
                                onClick: () => _ = Run(Pick)),
                policyHours is { } requiredHours
                    ? Description(editing is { } saved ? t.Format("Send.DeletesAt", saved.DeletesAt.ToLocalTime().ToString("g"))
                        : t.Format("Sharing.OrganizationLifetime", PolicyLifetime(requiredHours))).TextWrapping()
                    : VStack(8, ComboBox([t.Get("Common.OneHour"), t.Get("Send.OneDay"), t.Get("Send.TwoDays"),
                            t.Get("Send.ThreeDays"), t.Get("Send.SevenDays"), t.Get("Send.ThirtyDays"), t.Get("Send.Custom")],
                        duration, selected => { if (selected >= 0 && selected <= Lifetimes.Length) setDuration(selected); })
                        .Header(t.Get("Send.DeleteAfter")).AutomationName(t.Get("Send.DeleteAfter")).IsEnabled(!busy).CornerRadius(Radius),
                        duration == Lifetimes.Length ? DateAndTime(deleteDate, setDeleteDate, deleteTime, setDeleteTime,
                            t.Get("Send.DeletionDate")) : null,
                        Description(t.Get("Send.ASendCanBeKeptForUpTo31Days"))),
                ComboBox([t.Get("Send.Never"), t.Get("Common.OneHour"), t.Get("Send.OneDay"),
                        t.Get("Send.TwoDays"), t.Get("Send.ThreeDays"), t.Get("Send.SevenDays"),
                        t.Get("Send.ThirtyDays"), t.Get("Send.Custom")],
                    expiration, selected => { if (selected >= 0 && selected <= Lifetimes.Length + 1) setExpiration(selected); })
                    .Header(t.Get("Send.ExpiresAfter")).AutomationName(t.Get("Send.ExpiresAfter")).IsEnabled(!busy).CornerRadius(Radius),
                expiration == Lifetimes.Length + 1 ? DateAndTime(expireDate, setExpireDate, expireTime, setExpireTime,
                    t.Get("Send.ExpirationDate")) : null,
                Description(t.Get("Send.ExpirationHint")),
                formType == 2
                    ? Description(t.Get("Send.VerifiedRecipientsHint"))
                    : restrictions.RequiredAudience is not null
                        ? Description(t.Format("Send.PolicyAudience", AudienceLabel(chosenAudience))).TextWrapping()
                        : ComboBox(audienceChoices.Select(AudienceLabel).ToArray(), Array.IndexOf(audienceChoices, chosenAudience),
                            next => { if ((uint)next < (uint)audienceChoices.Length) setAudience((int)audienceChoices[next]); })
                            .Header(t.Get("Send.WhoCanView")).AutomationName(t.Get("Send.WhoCanView")).CornerRadius(Radius).IsEnabled(!busy),
                chosenAudience == SendAudience.Email ? TextBox(recipients, setRecipients, header: t.Get("Sharing.RecipientEmailsCommaSeparated"))
                    .AutomationName(t.Get("Sharing.RecipientEmailsCommaSeparated")).Ref(recipientsInput)
                    .Set(control => { control.MaxLength = 2500; EnterToSubmit.Bind(control, () => _ = Run(Save)); }).CornerRadius(Radius).IsEnabled(!busy) : null,
                chosenAudience == SendAudience.Email && restrictions.RecipientDomains is { Length: > 0 } domains
                    ? Description(t.Format("Send.PolicyDomains", domains)).TextWrapping() : null,
                chosenAudience == SendAudience.Password ? VStack(6,
                    PasswordBox().Header(editing?.Audience == SendAudience.Password
                        ? t.Get("Send.NewAccessPassword") : t.Get("Send.AccessPassword"))
                        .AutomationName(editing?.Audience == SendAudience.Password
                            ? t.Get("Send.NewAccessPassword") : t.Get("Send.AccessPassword"))
                        .Ref(password).MaxLength(256).CornerRadius(Radius)
                        .Set(control => EnterToSubmit.Bind(control, () => _ = Run(Save))).IsEnabled(!busy),
                    editing?.Audience == SendAudience.Password
                        ? Description(t.Get("Send.LeaveBlankToKeepTheCurrentPassword")) : null) : null,
                TextBox(views, setViews, header: t.Get("Send.MaximumViewsOptional")).AutomationName(t.Get("Send.MaximumViewsOptional")).Ref(viewsInput)
                    .Set(control => { control.MaxLength = 9; EnterToSubmit.Bind(control, () => _ = Run(Save)); }).CornerRadius(Radius).IsEnabled(!busy),
                restrictions.CanHideEmail
                    ? CheckBox(hideEmail, setHideEmail, t.Get("Send.HideMyEmailFromRecipients")).IsEnabled(!busy)
                    : Description(t.Get("Send.PolicyShowsEmail")).TextWrapping(),
                TextBox(privateNote, setPrivateNote, header: t.Get("Send.PrivateNote")).AutomationName(t.Get("Send.PrivateNote")).Ref(noteInput)
                    .Set(control => { control.AcceptsReturn = true; control.TextWrapping = TextWrapping.Wrap; control.MaxLength = 700; EnterToSubmit.Bind(control, () => _ = Run(Save)); })
                    .MinHeight(64).CornerRadius(Radius).IsEnabled(!busy),
                CheckBox(disabled, setDisabled, t.Get("Send.DeactivateThisSend")).IsEnabled(!busy),
                transfer is { } current && file is not null ? FileTransferStatus.View(t, current, Path.GetFileName(file)) : null,
                WrapActions(IconButton(editing is null ? t.Get("Send.Create") : t.Get("Common.Save"), AppIcons.Save, () => _ = Run(Save))
                        .AccentButton().IsEnabled(!busy && !readOnly && !string.IsNullOrWhiteSpace(name)),
                    Button(t.Get("Common.Cancel"), RequestCloseEditor).AutomationName(t.Get("Common.Cancel"))
                        .CornerRadius(Radius).IsEnabled(!busy))));
            Element? animatedForm = form is null ? null
                : Border(form)
                    .Ref(formRef)
                    .WithKey(editing is { } activeDraft ? $"send-edit:{activeDraft.Id:N}" : "send-new")
                    .OnMountAdd(element => PanelMotion.EnterWhenLoaded(element, horizontal: false));

            var visibleEntries = query.Length == 0
                ? (list?.Entries ?? []).Where(entry => selectedType is null || entry.Type == selectedType)
                : ready?.Entries ?? [];
            var rows = visibleEntries.Select(entry =>
            {
                var canEdit = restrictions.AllowsType(entry.Type);
                var typeName = TypeLabel(entry.Type);
                var date = entry.DeletesAt?.ToLocalTime().ToString("g");
                var details = VStack(6, BodyStrong(entry.Name).TextWrapping(),
                    Description(entry.Views < 0 ? typeName : t.Format("Send.ViewCount", typeName, entry.Views)),
                    entry.Disabled ? Description(t.Get("Send.Deactivated"))
                        : entry.Inactive ? Description(t.Get("Send.Inactive")) : null,
                    date is null ? null : Description(t.Format("Send.DeletesAt", date)),
                    entry.ExpiresAt is not { } expiry ? null : Description(t.Format("Send.ExpiresAt", expiry.ToLocalTime())),
                    string.IsNullOrWhiteSpace(entry.PrivateNote) ? null :
                        Expander(t.Get("Send.PrivateNote"), Description(entry.PrivateNote)).WholeCardHover().CornerRadius(Radius));
                var view = offline || !canEdit;
                var copyLink = IconButton(t.Get("Sharing.CopyLink"), AppIcons.Copy, () => _ = Run(token => Copy(entry.Id, token)))
                    .IsEnabled(!busy && !entry.Inactive && canEdit);
                var showQr = ActionGlyph(t.Get("QrCode.ShowQrCode"), AppIcons.QrCode, () => _ = Run(token => ShowQr(entry, token)))
                    .IsEnabled(!busy && !creating && !entry.Inactive && canEdit);
                var open = IconButton(t.Get(view ? "Send.ViewSend" : "Common.Edit"), view ? AppIcons.Eye : AppIcons.Edit,
                    () => _ = Run(token => StartEdit(entry.Id, token))).IsEnabled(!busy && !creating);
                var actions = offline
                        ? WrapActions(copyLink, showQr, open)
                        : deleting == entry.Id
                        ? WrapActions(Button(t.Get("Send.ConfirmRevoke"), () => _ = Run(token => Delete(entry.Id, token)))
                            .AutomationName(t.Get("Send.ConfirmRevoke"))
                            .CornerRadius(Radius).IsEnabled(!busy),
                            Button(t.Get("Common.Cancel"), () => confirmDelete(null))
                                .AutomationName(t.Get("Common.Cancel")).CornerRadius(Radius).IsEnabled(!busy))
                        : WrapActions(copyLink, showQr, open, IconButton(t.Get("Sharing.Revoke"), AppIcons.Delete, () => confirmDelete(entry.Id)).IsEnabled(!busy));
                return Surface(TrailingActionRow(null, details, actions, stackBelow: 600), 16)
                    .WithKey(entry.Id.ToString("N"));
            }).ToArray();

            var refresh = offline
                ? IconButton(t.Get("Vault.ReconnectAndSync"), AppIcons.Sync, props.Reconnect).IsEnabled(!busy && !props.Syncing)
                : IconButton(t.Get("Common.Refresh"), AppIcons.Sync, () => _ = Run(Load)).IsEnabled(!busy);
            var header = TrailingActionRow(null, HStack(12, Title(t.Get("Common.Send")), busy || props.Syncing || searching ? BusyRing() : null),
                WrapActions(offline ? null : IconButton(t.Get("Send.New"), AppIcons.Add, StartNew).AccentButton()
                    .IsEnabled(!busy && !creating && creatableTypes.Length > 0), refresh), stackBelow: 320);
            var page = ToolPage(VStack(16, header,
                offline ? Description(t.Get("Send.OfflineBrowsing")).TextWrapping()
                    : creatableTypes.Length == 0 ? Description(t.Get("Send.PolicyNoNewTextOrFile")).TextWrapping() : null,
                creating ? null : Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                    AutoSuggestBox(search, setSearch).PlaceholderText(t.Get("Send.SearchSends"))
                        .AutomationName(t.Get("Send.SearchSends")).QueryIcon(FontIcon(AppIcons.Search, WindowsIcons.Family, 14)).CornerRadius(Radius)
                        .Grid(row: 0, column: 0),
                    ComboBox([t.Get("Send.AllTypes"), t.Get("Send.Text"), t.Get("Send.File"),
                            t.Get("Send.VaultItem")], filter,
                        next => { if (next is >= 0 and <= 3) setFilter(next); }).AutomationName(t.Get("Send.SendType"))
                        .MinWidth(148).CornerRadius(Radius).Margin(8, 0, 0, 0)
                        .Set(combo => LockComboBoxWidth(combo))
                        .Grid(row: 0, column: 1)),
                animatedForm,
                list is not null && rows.Length == 0 && !busy && !creating && !searching
                    ? EmptyState(list.Entries.Length == 0 ? AppIcons.Send : AppIcons.Search, null,
                        t.Get(list.Entries.Length == 0 ? "Send.NoSendsYet" : "Send.NoMatchingSends"))
                    : null,
                VStack(10, rows)))
                .Set(control => props.ScrollPosition.Attach(control, ready: list is not null && !creating
                    && editing is null && filter == 0 && string.IsNullOrWhiteSpace(search)));
            return Grid(columns: [GridSize.Star()], rows: [GridSize.Star()], page,
                qrSend is not { } activeQr ? null : QrCodeDialog.Create(t, t.Get("QrCode.SendTitle"), activeQr.Name,
                    t.Get("QrCode.SendHint"), activeQr.Link, t.Get("Sharing.CopyLink"), props.Copy, Props.Theme,
                    () => setQrSend(null), canShow: () => props.Session.IsUnlocked),
                offline || !confirmingPublicAccess || qrSend is not null ? null : (ContentDialog(t.Get("Send.AllowAccessByLink"),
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
                    }).Opened(() =>
                    {
                        if (!props.Session.IsUnlocked || offline) setConfirmingPublicAccess(false);
                    }));
        }
    }
}
