using Arcwarden.Core;
using System.Security.Cryptography;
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
    private static Element ItemPane(string title, Element content, Element? headerAction, Element? footer) =>
        Surface(Grid(columns: [GridSize.Star()], rows: [GridSize.Auto, GridSize.Star(), GridSize.Auto],
            Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                Subtitle(title).TextWrapping().VAlign(VerticalAlignment.Center).Grid(row: 0, column: 0),
                headerAction?.VAlign(VerticalAlignment.Center).Grid(row: 0, column: 1))
                .Set(grid => grid.ColumnSpacing = 8).MinHeight(36).Grid(row: 0, column: 0),
            FadeScrollList(content).Margin(0, 10, 0, 0).Grid(row: 1, column: 0),
            footer?.Margin(0, 12, 0, 0).Grid(row: 2, column: 0)), 14);

    private sealed record EditorProps(UiText Text, VaultEditDraft Draft, IReadOnlyList<VaultFolder> Folders,
        bool Busy, Func<Func<Task>, CancellationToken, Task> RunSave, Action Cancel, GeneratorProps Generator, Action? AddAttachment,
        bool HasMasterPassword, VaultItems Vault, bool AllowPersonalOwnership, bool ReadOnly, Action Reconnect,
        VaultSession Session, Action<string, InfoBarSeverity> Notify, Action Committed, int DefaultUriMatch = 0,
        Action<VaultEditDraft>? PopOut = null);

    private sealed class VaultEditor : Component<EditorProps>
    {
        private sealed record EditRow<T>(Guid Id, T Value);

        public override Element Render()
        {
            var t = Props.Text;
            var window = UseWindow();
            var (attachments, setAttachments) = UseState(Array.Empty<StagedAttachment>());
            var (transfer, setTransfer) = UseState<(string Name, FileTransferProgress Value)?>(null);
            var (savedId, setSavedId) = UseState<Guid?>(null);
            var (uncertain, setUncertain) = UseState(false);
            var (localBusy, setLocalBusy) = UseState(false);
            var pending = UseRef<CancellationTokenSource?>(null);
            var (authorization, setAuthorization) = UseState<ItemAuthorizationRequest?>(null);
            var authorizationResult = UseRef<TaskCompletionSource<VaultItemAccess?>?>(null);
            UseEffect(() => () => pending.Current?.Cancel(), []);
            var busy = Props.Busy || localBusy;
            var inputBusy = busy || savedId is not null || uncertain;
            var creating = Props.Draft.Id == Guid.Empty;
            var secretsHidden = Props.Draft.SecretsHidden;
            var (itemType, setItemType) = UseState(Props.Draft.Type);
            var typeChanged = itemType != Props.Draft.Type;
            var initialValues = UseMemo(() => Props.Draft is { Type: 5, Id: var id } && id == Guid.Empty
                && string.IsNullOrEmpty(Props.Draft.Fields.GetValueOrDefault("privateKey"))
                ? WithSshKey(Props.Draft.Fields, VaultSshKey.Generate()) : Props.Draft.Fields, []);
            var (values, setValues) = UseState(initialValues);
            var latestValues = UseRef(initialValues);
            var (sshImport, setSshImport) = UseState<string?>(null);
            var (sshError, setSshError) = UseState<string?>(null);
            var sshPassphrase = UseRef<string?>(null);
            var (folder, setFolder) = UseState(Props.Draft.FolderId);
            var (favorite, setFavorite) = UseState(Props.Draft.Favorite ?? false);
            var (reprompt, setReprompt) = UseState(Props.Draft.RequireMasterPassword ?? false);
            var destinations = Props.Vault.Organizations.Where(owner => Props.Vault.Collections
                .Any(collection => collection.OrganizationId == owner.Id && collection.CanAddItems)).ToArray();
            var (organization, setOrganization) = UseState(Props.Draft.OrganizationId
                ?? (Props.AllowPersonalOwnership ? null : destinations.FirstOrDefault()?.Id));
            var (collections, setCollections) = UseState(UseMemo(() => new HashSet<Guid>(Props.Draft.CollectionIds ?? []), []));
            var ownerIds = new List<Guid?>();
            var ownerNames = new List<string>();
            if (Props.AllowPersonalOwnership || !creating && Props.Draft.OrganizationId is null)
            { ownerIds.Add(null); ownerNames.Add(t.Get("Vault.MyVault")); }
            foreach (var owner in destinations) { ownerIds.Add(owner.Id); ownerNames.Add(owner.Name); }
            if (organization is { } current && !ownerIds.Contains(current))
            {
                ownerIds.Add(current);
                ownerNames.Add(Props.Vault.Organizations.FirstOrDefault(owner => owner.Id == current)?.Name ?? t.Get("Vault.OrganizationVault"));
            }
            var availableCollections = Props.Vault.Collections.Where(collection => collection.OrganizationId == organization && collection.CanAddItems).ToArray();
            var validDestination = !creating || (organization is null ? Props.AllowPersonalOwnership
                : collections.Count > 0 && collections.All(id => availableCollections.Any(collection => collection.Id == id)));
            var (generatorField, setGeneratorField) = UseState<string?>(null);
            var initialWebsites = UseMemo(() => Rows(Props.Draft.Websites), []);
            var initialFields = UseMemo(() => Rows(Props.Draft.CustomFields), []);
            var (websites, setWebsites) = UseState(initialWebsites);
            var (customFields, setCustomFields) = UseState(initialFields);
            var latestFields = UseRef(initialFields);
            var fieldDrag = UseMemo(() => new CustomFieldDrag(), []);
            UseEffect(() => fieldDrag.Clear, []);
            var focusFieldGrip = UseRef<Guid?>(null);
            var (removedPasskeys, setRemovedPasskeys) = UseState(UseMemo<IReadOnlySet<int>>(() => new HashSet<int>(), []));
            var activeFolder = Props.Folders.FirstOrDefault(entry => entry.Id == folder);
            var folderIds = new Guid?[] { null }.Concat(Props.Folders.Select(entry => (Guid?)entry.Id)).ToList();
            var folderLabels = new List<string> { t.Get("Common.NoFolder") };
            folderLabels.AddRange(Props.Folders.Select(entry => entry.Name));
            if (folder is not null && activeFolder is null)
            {
                folderIds.Add(folder);
                folderLabels.Add(t.Get("Editor.CurrentFolder"));
            }

            VaultEditDraft CurrentDraft() => Props.Draft with
                {
                    Type = itemType,
                    Fields = latestValues.Current,
                    FolderId = folder,
                    Favorite = favorite,
                    RequireMasterPassword = reprompt,
                    OrganizationId = organization,
                    CollectionIds = creating ? collections.ToArray() : Props.Draft.CollectionIds,
                    Websites = itemType == 1 && (creating || typeChanged || !ReferenceEquals(websites, initialWebsites))
                        ? websites.Select(row => row.Value).ToArray() : null,
                    CustomFields = creating || typeChanged || !ReferenceEquals(latestFields.Current, initialFields)
                        ? latestFields.Current.Select(row => row.Value).ToArray() : null,
                    RemovedPasskeys = typeChanged ? new HashSet<int>() : removedPasskeys,
                };

            async Task<VaultItemAccess?> Access(Guid id, CancellationToken cancellation)
            {
                var ids = new[] { id };
                if (!Props.Session.RequiresItemAuthorization(ids)) return Props.Session.AcquireItemAccess(ids);
                var result = new TaskCompletionSource<VaultItemAccess?>(TaskCreationOptions.RunContinuationsAsynchronously);
                authorizationResult.Current = result;
                using var cancelled = cancellation.Register(() => result.TrySetCanceled(cancellation));
                setAuthorization(new([id], latestValues.Current.GetValueOrDefault("name") ?? "", access =>
                {
                    if (!result.TrySetResult(access)) access.Dispose();
                }));
                try { return await result.Task; }
                finally
                {
                    authorizationResult.Current = null;
                    if (!cancellation.IsCancellationRequested) setAuthorization(null);
                }
            }

            async void Save()
            {
                if (busy || uncertain || pending.Current is not null) return;
                if (savedId is null && (!validDestination || !VaultSession.AreItemFieldsValid(itemType, latestValues.Current)
                    || string.IsNullOrWhiteSpace(latestValues.Current.GetValueOrDefault("name")))) return;
                using var request = new CancellationTokenSource();
                pending.Current = request;
                setLocalBusy(true);
                Guid? writtenId = savedId;
                try
                {
                    await Props.RunSave(async () =>
                    {
                        if (!Props.ReadOnly)
                            foreach (var file in attachments) file.Validate();
                        if (writtenId is null)
                        {
                            if (creating) writtenId = await Props.Session.CreateItemWithIdAsync(CurrentDraft(), request.Token);
                            else
                            {
                                await Props.Session.UpdateItemAsync(CurrentDraft(), request.Token);
                                writtenId = Props.Draft.Id;
                            }
                            request.Token.ThrowIfCancellationRequested();
                            setSavedId(writtenId);
                            Props.Committed();
                        }
                        if (Props.Session.IsOffline)
                        {
                            Props.Notify(t.Get("Vault.SavedLocallyPendingSync"), InfoBarSeverity.Success);
                            Props.Cancel();
                            return;
                        }
                        try
                        {
                            await Props.Session.SyncAsync(request.Token);
                        }
                        catch (Exception error) when (attachments.Length == 0
                            && (error is HttpRequestException { StatusCode: null } || error is OperationCanceledException && !request.Token.IsCancellationRequested))
                        {
                            Props.Notify(t.Get("Editor.Saved"), InfoBarSeverity.Success);
                            Props.Cancel();
                            return;
                        }
                        var remaining = attachments.ToList();
                        foreach (var file in attachments)
                        {
                            request.Token.ThrowIfCancellationRequested();
                            file.Validate();
                            using var access = await Access(writtenId.Value, request.Token);
                            if (access is null) return;
                            using var progress = window is null ? null
                                : new FileTransferObserver(window.NativeWindow.DispatcherQueue, request.Token,
                                    value => setTransfer((file.Name, value)));
                            await Props.Session.AddAttachmentAsync(writtenId.Value, file.Path, request.Token, progress);
                            remaining.Remove(file);
                            setAttachments(remaining.ToArray());
                            await Props.Session.SyncAsync(request.Token);
                        }
                        request.Token.ThrowIfCancellationRequested();
                        Props.Notify(t.Get("Editor.Saved"), InfoBarSeverity.Success);
                        Props.Cancel();
                    }, request.Token);
                }
                catch (VaultCreationUnconfirmedException)
                {
                    if (request.IsCancellationRequested) return;
                    setUncertain(true);
                    Props.Notify(t.Get("Editor.CreateResultUnconfirmed"), InfoBarSeverity.Error);
                }
                catch (Exception error) when (error is VaultInputException or SendInputException or BitwardenException or HttpRequestException
                    or IOException or UnauthorizedAccessException or CryptographicException or FormatException or InvalidOperationException
                    or OperationCanceledException or System.Runtime.InteropServices.COMException)
                {
                    if (!request.IsCancellationRequested)
                        Props.Notify(writtenId is not null
                            ? t.Get("Editor.SavedWithIncompleteAttachments")
                            : t.Get("Editor.SaveFailed"), InfoBarSeverity.Error);
                }
                catch (Exception error)
                {
                    CrashGuard.Record(error, "VaultEditor.Save");
                    if (!request.IsCancellationRequested)
                        Props.Notify(writtenId is not null
                            ? t.Get("Editor.SavedWithIncompleteAttachments")
                            : t.Get("Editor.SaveFailed"), InfoBarSeverity.Error);
                }
                finally
                {
                    pending.Current = null;
                    if (!request.IsCancellationRequested)
                    {
                        setTransfer(null);
                        setLocalBusy(false);
                    }
                }
            }

            void StageAttachmentPaths(IEnumerable<string> paths)
            {
                if (busy || uncertain || Props.ReadOnly) return;
                var next = new List<StagedAttachment>(attachments);
                var duplicate = false;
                var invalid = false;
                foreach (var path in paths)
                {
                    try
                    {
                        var file = StagedAttachment.FromPath(path);
                        if (next.Any(existing => existing.Name == file.Name || string.Equals(existing.Path, file.Path, StringComparison.OrdinalIgnoreCase)))
                        {
                            duplicate = true;
                            continue;
                        }
                        next.Add(file);
                    }
                    catch (Exception error) when (error is VaultInputException or IOException or UnauthorizedAccessException or ArgumentException)
                    {
                        invalid = true;
                    }
                }
                if (next.Count != attachments.Length) setAttachments(next.ToArray());
                if (duplicate) Props.Notify(t.Get("Editor.DuplicateStagedAttachment"), InfoBarSeverity.Error);
                else if (invalid) Props.Notify(t.Get("Editor.InvalidAttachmentFile"), InfoBarSeverity.Error);
            }

            async void PickAttachment()
            {
                if (busy || uncertain || Props.ReadOnly || pending.Current is not null || window is null) return;
                using var request = new CancellationTokenSource();
                pending.Current = request;
                setLocalBusy(true);
                try
                {
                    var picker = new FileOpenPicker(window.AppWindow.Id);
                    picker.FileTypeFilter.Add("*");
                    var picked = await picker.PickMultipleFilesAsync();
                    if (picked is null || picked.Count == 0 || request.IsCancellationRequested) return;
                    var paths = picked.Select(file => file.Path).Where(path => !string.IsNullOrWhiteSpace(path)).ToArray();
                    if (paths.Length > 0) StageAttachmentPaths(paths);
                }
                catch (Exception error) when (error is VaultInputException or IOException or UnauthorizedAccessException or ArgumentException
                    or System.Runtime.InteropServices.COMException)
                {
                    if (!request.IsCancellationRequested)
                        Props.Notify(t.Get("Editor.InvalidAttachmentFile"), InfoBarSeverity.Error);
                }
                catch (Exception error)
                {
                    CrashGuard.Record(error, "VaultEditor.PickAttachment");
                    if (!request.IsCancellationRequested)
                        Props.Notify(t.Get("Editor.InvalidAttachmentFile"), InfoBarSeverity.Error);
                }
                finally
                {
                    pending.Current = null;
                    if (!request.IsCancellationRequested) setLocalBusy(false);
                }
            }

            void SetValue(string key, string value)
            {
                latestValues.Current = new Dictionary<string, string>(latestValues.Current) { [key] = value };
                setValues(latestValues.Current);
            }

            void ApplySshKey(VaultSshKey key)
            {
                latestValues.Current = WithSshKey(latestValues.Current, key);
                setValues(latestValues.Current);
            }

            void ImportSshKey(string? supplied = null, string? passphrase = null)
            {
                if ((!creating && !typeChanged) || itemType != 5 || inputBusy || Props.ReadOnly || pending.Current is not null
                    || !Props.Generator.IsCurrentUnlockedView()) return;
                CrashGuard.Run("VaultEditor.ImportSshKey", async () =>
                {
                using var request = new CancellationTokenSource();
                pending.Current = request;
                setLocalBusy(true);
                setSshError(null);
                string? text = supplied;
                try
                {
                    if (text is null)
                    {
                        var clipboard = Windows.ApplicationModel.DataTransfer.Clipboard.GetContent();
                        if (clipboard.Contains(Windows.ApplicationModel.DataTransfer.StandardDataFormats.Text))
                            text = await clipboard.GetTextAsync();
                    }
                    if (string.IsNullOrWhiteSpace(text)) throw new SshKeyImportException(SshKeyImportProblem.Invalid);
                    var key = await Task.Run(() => VaultSshKey.Import(text, passphrase), request.Token);
                    if (request.IsCancellationRequested || !Props.Generator.IsCurrentUnlockedView()) return;
                    ApplySshKey(key);
                    sshPassphrase.Current = null;
                    setSshImport(null);
                }
                catch (Exception error) when (error is SshKeyImportException or OperationCanceledException
                    or System.Runtime.InteropServices.COMException or UnauthorizedAccessException)
                {
                    if (request.IsCancellationRequested || !Props.Generator.IsCurrentUnlockedView()) return;
                    var message = error switch
                    {
                        SshKeyImportException { Problem: SshKeyImportProblem.PassphraseRequired } => "Ssh.PassphraseRequired",
                        SshKeyImportException { Problem: SshKeyImportProblem.WrongPassphraseOrDamaged } => "Ssh.WrongPassphrase",
                        SshKeyImportException { Problem: SshKeyImportProblem.Unsupported } => "Ssh.UnsupportedKey",
                        _ => "Ssh.InvalidKey",
                    };
                    if (supplied is not null || message == "Ssh.PassphraseRequired")
                    {
                        setSshImport(text);
                        setSshError(supplied is null ? null : t.Get(message));
                    }
                    else Props.Notify(t.Get(message), InfoBarSeverity.Error);
                }
                catch (Exception error)
                {
                    CrashGuard.Record(error, "VaultEditor.ImportSshKey");
                    if (!request.IsCancellationRequested && Props.Generator.IsCurrentUnlockedView())
                        Props.Notify(t.Get("Ssh.InvalidKey"), InfoBarSeverity.Error);
                }
                finally
                {
                    pending.Current = null;
                    if (!request.IsCancellationRequested) setLocalBusy(false);
                }
                });
            }

            void ChangeItemType(int nextType)
            {
                if (nextType == itemType || inputBusy || secretsHidden) return;
                if (!creating && Props.Draft.Type == 1 && Props.Draft.Passkeys is { Count: > 0 }) return;
                var nextValues = new Dictionary<string, string>(StringComparer.Ordinal)
                {
                    ["name"] = latestValues.Current.GetValueOrDefault("name") ?? "",
                    ["notes"] = latestValues.Current.GetValueOrDefault("notes") ?? "",
                };
                foreach (var field in VaultSession.ItemTypeFields(nextType))
                    nextValues[field] = latestValues.Current.TryGetValue(field, out var existing) ? existing : "";
                if (nextType == 5 && string.IsNullOrEmpty(nextValues.GetValueOrDefault("privateKey")))
                    nextValues = new Dictionary<string, string>(WithSshKey(nextValues, VaultSshKey.Generate()), StringComparer.Ordinal);
                latestValues.Current = nextValues;
                setValues(nextValues);
                if (nextType == 1 && websites.Length == 0)
                    setWebsites([new(Guid.NewGuid(), new(""))]);
                var allowedLinks = LinkedFields(nextType).Select(entry => entry.Id).ToHashSet();
                var compatibleFields = latestFields.Current
                    .Where(row => row.Value.Type != VaultFieldType.Linked || (row.Value.LinkedId is { } id && allowedLinks.Contains(id)))
                    .ToArray();
                if (compatibleFields.Length != latestFields.Current.Length)
                {
                    latestFields.Current = compatibleFields;
                    setCustomFields(compatibleFields);
                }
                setGeneratorField(null);
                setItemType(nextType);
            }

            Element HiddenField(string label) => VStack(3, Caption(label), Description(t.Get("Editor.HiddenByCollection")));

            Element SshKeyFields() => VStack(8,
                secretsHidden ? HiddenField(FieldLabel(t, "privateKey"))
                    : SecretBox(t, values.GetValueOrDefault("privateKey") ?? "", FieldLabel(t, "privateKey"),
                    _ => { }, Save, inputBusy, multiline: true, readOnly: true),
                TextBox(values.GetValueOrDefault("publicKey") ?? "", header: FieldLabel(t, "publicKey"))
                    .AutomationName(FieldLabel(t, "publicKey")).CornerRadius(Radius).Set(control =>
                    {
                        control.IsReadOnly = true;
                        control.TextWrapping = TextWrapping.Wrap;
                    }),
                TextBox(values.GetValueOrDefault("keyFingerprint") ?? "", header: FieldLabel(t, "keyFingerprint"))
                    .AutomationName(FieldLabel(t, "keyFingerprint")).CornerRadius(Radius).Set(control => control.IsReadOnly = true),
                (creating || typeChanged) ? WrapActions(
                    IconButton(t.Get("Ssh.ImportFromClipboard"), AppIcons.Paste, () => ImportSshKey()).IsEnabled(!inputBusy && !Props.ReadOnly),
                    IconButton(t.Get("Ssh.GenerateKey"), AppIcons.Refresh, () =>
                    {
                        if (!Props.Generator.IsCurrentUnlockedView() || pending.Current is not null || Props.ReadOnly) return;
                        ApplySshKey(VaultSshKey.Generate());
                    }).IsEnabled(!inputBusy && !Props.ReadOnly)) : null);

            Element Field(string name)
            {
                var value = values[name];
                var label = FieldLabel(t, name);
                void Change(string next) => SetValue(name, name == "pin" ? string.Concat(next.Where(char.IsAsciiDigit)) : next);
                if (name is "dateOfBirth" or "issueDate" or "expirationDate")
                    return new ComponentElement(typeof(ItemDateField), new ItemDateProps(t, label, value, Change, Save, inputBusy)).WithKey(name);
                if (name == "accountType")
                {
                    var choices = new[] { "" }.Concat(BankAccountTypes).ToList();
                    if (!choices.Contains(value)) choices.Add(value);
                    return EditorChoice(label, choices.Select(choice => choice.Length == 0 ? t.Get("Editor.NotSpecified")
                        : DisplayField(t, name, choice)).ToArray(), choices.IndexOf(value), index => Change(choices[index]), inputBusy);
                }
                if (secretsHidden && VaultSession.IsSensitiveField(name)) return HiddenField(label);
                if (VaultSession.IsSensitiveField(name))
                {
                    var secret = SecretBox(t, value, label, Change, Save, inputBusy,
                        maxLength: itemType >= 6 ? 1000 : 0);
                    return name == "password"
                        ? Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                            secret.WithKey(generatorField == name ? "picker-open" : "picker-closed").Grid(row: 0, column: 0),
                            ActionGlyph(t.Get("Editor.GeneratePassword"), AppIcons.Refresh, () => setGeneratorField(name))
                                .IsEnabled(!inputBusy).VAlign(VerticalAlignment.Bottom).Grid(row: 0, column: 1)) with { ColumnSpacing = 6 }
                        : secret;
                }
                var field = EditBox(value, label, Change, Save, inputBusy,
                    multiline: name == "notes", maxLength: name == "name" ? 200
                        : itemType >= 6 && name != "notes" ? 1000 : 10000);
                return itemType == 1 && name == "username"
                    ? Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                        field.Grid(row: 0, column: 0),
                        ActionGlyph(t.Get("Editor.GenerateUsername"), AppIcons.Refresh, () => setGeneratorField(name))
                            .IsEnabled(!inputBusy).VAlign(VerticalAlignment.Bottom).Grid(row: 0, column: 1)) with { ColumnSpacing = 6 }
                    : field;
            }

            var links = LinkedFields(itemType);
            VaultFieldType[] fieldTypes = secretsHidden ? [VaultFieldType.Text, VaultFieldType.Boolean]
                : links.Length == 0 ? [VaultFieldType.Text, VaultFieldType.Hidden, VaultFieldType.Boolean]
                : [VaultFieldType.Text, VaultFieldType.Hidden, VaultFieldType.Boolean, VaultFieldType.Linked];
            var fieldTypeLabels = fieldTypes.Select(type => t.Get(type switch
            {
                VaultFieldType.Text => "Send.Text",
                VaultFieldType.Hidden => "Editor.Hidden",
                VaultFieldType.Boolean => "Editor.Checkbox",
                _ => "Editor.Linked",
            })).ToArray();
            var remove = t.Get("Common.Remove");
            var websiteLabel = t.Get("Editor.WebsiteURI");
            var matchLabel = t.Get("Editor.MatchDetection");
            var matchMethods = UriMatchLabels(t);
            var defaultMatch = Props.DefaultUriMatch is >= 0 and < 6 ? Props.DefaultUriMatch : 0;
            var matchTypes = new[]
            {
                t.Format("Editor.DefaultWithMethod", matchMethods[defaultMatch]),
                matchMethods[0], matchMethods[1], matchMethods[2], matchMethods[3], matchMethods[4], matchMethods[5],
            };
            Element WebsiteRow(EditRow<VaultWebsite> row)
            {
                void Change(VaultWebsite value) => setWebsites(UpdateRow(websites, row, value));
                var primary = websites.FirstOrDefault()?.Id == row.Id;
                return Surface(VStack(8,
                    EditBox(row.Value.Address, primary ? t.Get("Editor.PrimaryWebsite") : websiteLabel,
                        value => Change(row.Value with { Address = value }), Save, inputBusy),
                    Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                        EditorChoice(matchLabel, matchTypes, (row.Value.Match ?? -1) + 1,
                            next => Change(row.Value with { Match = next == 0 ? null : next - 1 }), inputBusy).Grid(row: 0, column: 0),
                        HStack(4,
                            !primary ? ActionGlyph(t.Get("Editor.MakePrimaryWebsite"), AppIcons.ArrowUp,
                                () => setWebsites([row, .. RemoveRow(websites, row.Id)])).IsEnabled(!inputBusy) : null,
                            ActionGlyph(remove, AppIcons.Delete, () => setWebsites(RemoveRow(websites, row.Id)))
                                .IsEnabled(!inputBusy)).VAlign(VerticalAlignment.Bottom).Grid(row: 0, column: 1)) with { ColumnSpacing = 8 }), 12)
                    .WithKey(row.Id.ToString("N"));
            }

            bool IsProtected(EditRow<VaultCustomField> row) =>
                secretsHidden && VaultSession.IsProtectedCustomField(row.Value.Type);

            void SetFields(EditRow<VaultCustomField>[] rows)
            {
                latestFields.Current = rows;
                setCustomFields(rows);
            }

            bool MoveField(Guid id, int step, Guid? destination = null, bool keepFocus = true)
            {
                if (inputBusy || Props.ReadOnly) return false;
                var current = latestFields.Current;
                var positions = Enumerable.Range(0, current.Length).Where(index => !IsProtected(current[index])).ToArray();
                var start = Array.FindIndex(positions, index => current[index].Id == id);
                var end = destination is { } target
                    ? Array.FindIndex(positions, index => current[index].Id == target) : start + step;
                if (start < 0 || end < 0 || end >= positions.Length || start == end) return false;

                var changed = (EditRow<VaultCustomField>[])current.Clone();
                var direction = Math.Sign(end - start);
                for (var index = start; index != end; index += direction)
                    changed[positions[index]] = current[positions[index + direction]];
                changed[positions[end]] = current[positions[start]];
                if (keepFocus) focusFieldGrip.Current = id;
                SetFields(changed);
                return true;
            }

            var movableFields = customFields.Where(row => !IsProtected(row)).Select((row, index) => (row.Id, index))
                .ToDictionary(entry => entry.Id, entry => entry.index);

            Element? ReorderField(EditRow<VaultCustomField> row)
            {
                if (movableFields.Count < 2 || !movableFields.TryGetValue(row.Id, out var position)) return null;
                var actions = new List<VaultAction>(2);
                if (position > 0) actions.Add(new(t.Get("Editor.MoveFieldUp"), AppIcons.ArrowUp, () => MoveField(row.Id, -1)));
                if (position < movableFields.Count - 1)
                    actions.Add(new(t.Get("Editor.MoveFieldDown"), AppIcons.ArrowDown, () => MoveField(row.Id, 1)));
                var displayName = string.IsNullOrWhiteSpace(row.Value.Name) ? t.Get("Editor.FieldName") : row.Value.Name;
                var enabled = !inputBusy && !Props.ReadOnly;
                return ActionMenu(ActionGlyph(t.Format("Editor.ReorderField", displayName), AppIcons.Reorder).IsEnabled(enabled), actions)
                    .Set(control =>
                    {
                        fieldDrag.BindHandle(control, row.Id, enabled, direction => MoveField(row.Id, direction));
                        if (focusFieldGrip.Current != row.Id) return;
                        focusFieldGrip.Current = null;
                        control.DispatcherQueue.TryEnqueue(() =>
                        {
                            if (control.IsLoaded && control.IsEnabled) control.Focus(FocusState.Keyboard);
                        });
                    });
            }

            Element CustomFieldRow(EditRow<VaultCustomField> row)
            {
                var field = row.Value;
                if (IsProtected(row))
                    return Surface(HiddenField(string.IsNullOrEmpty(field.Name) ? t.Get("Editor.Hidden") : field.Name), 12)
                        .WithKey(row.Id.ToString("N"));
                var valueLabel = t.Get("Editor.Value");
                void Change(VaultCustomField value) => SetFields(UpdateRow(latestFields.Current, row, value));
                var linkIndex = Array.FindIndex(links, entry => entry.Id == field.LinkedId);
                var editor = field.Type switch
                {
                    VaultFieldType.Text => EditBox(field.Value, valueLabel, value => Change(field with { Value = value }), Save, inputBusy),
                    VaultFieldType.Hidden => SecretBox(t, field.Value, valueLabel, value => Change(field with { Value = value }), Save, inputBusy),
                    VaultFieldType.Boolean => CheckBox(field.Value.Equals("true", StringComparison.OrdinalIgnoreCase),
                        value => Change(field with { Value = value ? "true" : "false" }), valueLabel).IsEnabled(!inputBusy),
                    VaultFieldType.Linked => EditorChoice(t.Get("Editor.LinkTo"),
                        links.Select(entry => FieldLabel(t, entry.Field)).ToArray(), linkIndex,
                        index => Change(field with { LinkedId = links[index].Id }), inputBusy),
                    _ => Description(t.Get("Editor.ExistingFieldValueIsPreserved")),
                };
                var grip = ReorderField(row);
                var nameInput = EditBox(field.Name, t.Get("Editor.FieldName"), name => Change(field with { Name = name }), Save, inputBusy);
                return Border(Surface(VStack(8,
                    grip is null ? nameInput : (Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                        nameInput.Grid(row: 0, column: 0),
                        grip.VAlign(VerticalAlignment.Bottom).Grid(row: 0, column: 1)) with { ColumnSpacing = 6 }),
                    Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                        EditorChoice(t.Get("Editor.FieldType"), fieldTypeLabels, Array.IndexOf(fieldTypes, field.Type), index =>
                        {
                            var type = fieldTypes[index];
                            if (type != field.Type)
                                Change(field with
                                {
                                    Type = type,
                                    Value = type == VaultFieldType.Boolean ? "false" : "",
                                    LinkedId = type == VaultFieldType.Linked ? links[0].Id : null,
                                });
                        }, inputBusy).Grid(row: 0, column: 0),
                        ActionGlyph(remove, AppIcons.Delete, () => SetFields(RemoveRow(latestFields.Current, row.Id)))
                            .IsEnabled(!inputBusy).VAlign(VerticalAlignment.Bottom).Grid(row: 0, column: 1)) with { ColumnSpacing = 8 },
                    editor), 12)).CornerRadius(Radius).BorderThickness(1)
                    .Set(control => fieldDrag.BindTarget(control, row.Id, grip is not null && !inputBusy,
                        source => MoveField(source, 0, row.Id, keepFocus: false))).WithKey(row.Id.ToString("N"));
            }

            var options = VStack(10,
                Caption(t.Get("Editor.Organization")).Foreground(Theme.SecondaryText),
                ownerIds.Count == 0 ? Description(t.Get("Editor.NoWritableVault"))
                    : EditorChoice(t.Get("Editor.Owner"), ownerNames.ToArray(), ownerIds.IndexOf(organization), index =>
                    {
                        setOrganization(ownerIds[index]); setCollections([]);
                    }, inputBusy || !creating),
                !creating || organization is null ? null : VStack(8,
                    BodyStrong(t.Get("Editor.Collections")),
                    availableCollections.Length == 0 ? Description(t.Get("Editor.NoWritableCollections")) : null,
                    VStack(8, availableCollections.Select(collection => (Element)CheckBox(collections.Contains(collection.Id), selected =>
                    {
                        var next = new HashSet<Guid>(collections);
                        if (selected) next.Add(collection.Id); else next.Remove(collection.Id);
                        setCollections(next);
                    }, collection.Name).IsEnabled(!inputBusy)).ToArray())),
                EditorChoice(t.Get("Vault.Folder"), folderLabels.ToArray(), folderIds.IndexOf(folder),
                    index => setFolder(folderIds[index]), inputBusy),
                CheckBox(favorite, setFavorite, t.Get("Editor.Favorite")).IsEnabled(!inputBusy),
                CheckBox(reprompt, setReprompt, t.Get("Editor.MasterPasswordRePrompt"))
                    .IsEnabled(!inputBusy && Props.HasMasterPassword && !secretsHidden));
            var passkeys = Props.Draft.Id == Guid.Empty ? null : Props.Draft.Passkeys;
            var hasPasskeys = passkeys is { Count: > 0 };
            var canChangeType = !secretsHidden && (creating || !hasPasskeys);
            var typeLabels = VaultTypes.Select(type => ItemKind(t, type)).ToArray();
            var fields = itemType == 5 ? Array.Empty<Element>() : values.Keys.Where(name => name is not ("name" or "notes" or "uri")).Select(name => Field(name).WithKey($"{itemType}:{name}")).ToArray();
            var kind = ItemKind(t, itemType);
            var title = Props.Draft.Id == Guid.Empty
                ? t.Format("Editor.NewItem", t.InSentence(kind))
                : t.Format("Editor.EditItem", t.InSentence(kind));
            var attachmentRows = attachments.Select(file => Surface(Grid(
                columns: [GridSize.Auto, GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                FileDropZone.FileIconBadge(file.Name).Grid(row: 0, column: 0),
                VStack(2, BodyStrong(file.Name).TextTrimming(TextTrimming.CharacterEllipsis).ToolTip(file.Name),
                    Caption(FileDropZone.FormatBytes(file.Length))
                        .Foreground(Theme.SecondaryText)).VAlign(VerticalAlignment.Center).Margin(10, 0, 8, 0).Grid(row: 0, column: 1),
                ActionGlyph(t.Format("Editor.RemoveAttachment", file.Name), AppIcons.Delete,
                    () => setAttachments(attachments.Where(value => value.Id != file.Id).ToArray()))
                    .IsEnabled(!busy).VAlign(VerticalAlignment.Center).Grid(row: 0, column: 2)), 10).WithKey(file.Id.ToString("N"))).ToArray();
            var content = VStack(16,
                Border(Surface(VStack(8,
                    Description(t.Get("Editor.OfflineEditsHint")),
                    IconButton(t.Get("Editor.Reconnect"), AppIcons.Sync, Props.Reconnect).IsEnabled(!busy))))
                    .IsVisible(Props.ReadOnly)
                    .WithKey("offline-edit-notice"),
                Border(Surface(Description(uncertain
                    ? t.Get("Editor.UnconfirmedCreateHint")
                    : t.Get("Editor.PendingAttachmentsHint"))))
                    .IsVisible(savedId is not null || uncertain).WithKey("editor-save-status"),
                secretsHidden ? Description(t.Get("Editor.CollectionEditHint")).TextWrapping() : null,
                secretsHidden ? null : VStack(6,
                    EditorChoice(t.Get("Vault.ItemType"), typeLabels, Array.IndexOf(VaultTypes, itemType),
                        index => ChangeItemType(VaultTypes[index]), inputBusy || !canChangeType),
                    !creating && hasPasskeys ? Description(t.Get("Editor.RemovePasskeysToChangeType")).TextWrapping()
                        : !creating && typeChanged ? Description(t.Get("Editor.ChangeTypeHint")).TextWrapping() : null),
                Field("name").WithKey("name"),
                itemType == 5 ? SshKeyFields() : fields.Length == 0 ? null : VStack(12, fields),
                itemType == 1 ? VStack(8,
                    BodyStrong(t.Get("Editor.WebsitesAndApps")),
                    VStack(8, websites.Select(WebsiteRow).ToArray()),
                    IconButton(t.Get("Editor.AddWebsite"), AppIcons.Add,
                        () => setWebsites([.. websites, new(Guid.NewGuid(), new(""))])).IsEnabled(!inputBusy)) : null,
                itemType != 1 || passkeys is not { Count: > 0 } ? null : VStack(8, BodyStrong(t.Get("Vault.Passkeys")),
                    Description(t.Get("Editor.SelectedPasskeysWillBeRemovedWhenYouSave")),
                    VStack(8, passkeys.Select(passkey =>
                    {
                        var name = string.IsNullOrEmpty(passkey.UserName) ? passkey.RelyingParty
                            : $"{passkey.RelyingParty} · {passkey.UserName}";
                        return (Element)CheckBox(removedPasskeys.Contains(passkey.SourceIndex), removePasskey =>
                        {
                            var next = new HashSet<int>(removedPasskeys);
                            if (removePasskey) next.Add(passkey.SourceIndex);
                            else next.Remove(passkey.SourceIndex);
                            setRemovedPasskeys(next);
                        }, t.Format("Editor.RemovePasskey", name)).IsEnabled(!inputBusy);
                    }).ToArray())),
                options, Field("notes"),
                VStack(8, BodyStrong(t.Get("Vault.CustomFields")),
                    VStack(8, customFields.Select(CustomFieldRow).ToArray()),
                    IconButton(t.Get("Editor.AddField"), AppIcons.Add,
                        () => SetFields([.. latestFields.Current, new(Guid.NewGuid(), new(""))])).IsEnabled(!inputBusy)),
                !creating ? Props.AddAttachment is null ? null : IconButton(t.Get("Attachments.AddAttachment"), AppIcons.Attach, Props.AddAttachment)
                    .IsEnabled(!busy && !Props.ReadOnly && savedId is null)
                    : VStack(10,
                        BodyStrong(t.Get("Common.Attachments")),
                        transfer is { } activeTransfer ? Surface(FileTransferStatus.View(t, activeTransfer.Value, activeTransfer.Name), 12) : null,
                        attachmentRows.Length > 0 ? VStack(6, attachmentRows) : null,
                        FileDropZone.Surface(
                            attachmentRows.Length > 0
                                ? FileDropZone.CompactContent(
                                    t.Get("Attachments.DropZoneCompactTitle"),
                                    t.Get("Editor.StagedAttachmentsHint"),
                                    IconButton(t.Get("Attachments.AddAttachment"), AppIcons.Add, PickAttachment)
                                        .IsEnabled(!busy && !Props.ReadOnly && !uncertain))
                                : FileDropZone.HeroContent(
                                    t.Get("Attachments.DropZoneTitle"),
                                    t.Get("Editor.StagedAttachmentsHint"),
                                    IconButton(t.Get("Attachments.BrowseFiles"), AppIcons.Add, PickAttachment)
                                        .IsEnabled(!busy && !Props.ReadOnly && !uncertain)),
                            () => creating && !busy && !Props.ReadOnly && !uncertain,
                            () => t.Get("Attachments.DropToAttach"),
                            StageAttachmentPaths,
                            onClick: PickAttachment)));
            var saveLabel = savedId is null ? t.Get("Common.Save") : attachments.Length > 0
                ? t.Get("Editor.RetryUpload") : t.Get("Editor.Finish");
            var headerAction = busy || Props.PopOut is not null
                ? HStack(4,
                    busy ? BusyRing().VAlign(VerticalAlignment.Center) : null,
                    Props.PopOut is not null && !busy && savedId is null && !uncertain
                        ? ActionGlyph(t.Get("Window.OpenInNewWindow"), AppIcons.PopoutWindow, () => Props.PopOut(CurrentDraft()))
                        : null)
                : null;
            var pane = ItemPane(title, content, headerAction,
                HStack(8,
                    Button(savedId is not null || uncertain ? t.Get("Common.Close") : t.Get("Common.Cancel"), Props.Cancel)
                        .AutomationName(savedId is not null || uncertain ? t.Get("Common.Close") : t.Get("Common.Cancel"))
                        .CornerRadius(Radius).IsEnabled(!busy),
                    IconButton(saveLabel, AppIcons.Save, Save).AccentButton()
                    .IsEnabled(!busy && !uncertain && (savedId is not null || validDestination
                        && VaultSession.AreItemFieldsValid(itemType, values) && !string.IsNullOrWhiteSpace(values.GetValueOrDefault("name")))))
                    .HAlign(HorizontalAlignment.Right));
            return Grid(columns: [GridSize.Star()], rows: [GridSize.Star()], pane,
                generatorField is null ? null : new ComponentElement(typeof(GeneratorPage), Props.Generator with
                {
                    UsePassword = generatorField == "password" ? password => SetValue("password", password) : null,
                    UseUsername = generatorField == "username" ? username => SetValue("username", username) : null,
                    Website = generatorField == "username"
                        ? websites.Select(row => WebsiteUri(row.Value.Address)).FirstOrDefault(uri => uri is not null) : null,
                    Close = () => setGeneratorField(null),
                }).WithKey(generatorField),
                sshImport is null ? null : DialogChrome.Create(t, t.Get("Ssh.ImportFromClipboard"),
                    VStack(10, Description(t.Get("Ssh.PassphraseRequired")),
                        PasswordBox(sshPassphrase.Current ?? "", value => sshPassphrase.Current = value)
                            .AutomationName(t.Get("Ssh.Passphrase")).CornerRadius(Radius).IsEnabled(!localBusy)
                            .Set(control =>
                            {
                                control.PasswordRevealMode = PasswordRevealMode.Hidden;
                                control.MaxLength = 4096;
                                EnterToSubmit.Bind(control, () => ImportSshKey(sshImport, sshPassphrase.Current));
                            }),
                        sshError is null ? null : Body(sshError).Foreground(Theme.Ref("SystemFillColorCriticalBrush")).TextWrapping(),
                        localBusy ? BusyRing() : IconButton(t.Get("Settings.Import"), AppIcons.Import,
                            () => ImportSshKey(sshImport, sshPassphrase.Current)).AccentButton()),
                    Props.Generator.Theme, canShow: Props.Generator.IsCurrentUnlockedView).Closed(_ =>
                    {
                        pending.Current?.Cancel();
                        setLocalBusy(false);
                        sshPassphrase.Current = null;
                        setSshImport(null);
                        setSshError(null);
                    }).WithKey("ssh-import"),
                authorization is null ? null : new ComponentElement(typeof(ItemAuthorizationDialog),
                    new ItemAuthorizationProps(t, Props.Session, authorization, Props.Generator.Theme, () =>
                    {
                        authorizationResult.Current?.TrySetResult(null);
                        setAuthorization(null);
                    })));
        }

        private static IReadOnlyDictionary<string, string> WithSshKey(IReadOnlyDictionary<string, string> fields, VaultSshKey key) =>
            new Dictionary<string, string>(fields)
            {
                ["privateKey"] = key.PrivateKey,
                ["publicKey"] = key.PublicKey,
                ["keyFingerprint"] = key.Fingerprint,
            };

        private static EditRow<T>[] Rows<T>(IReadOnlyList<T>? entries) =>
            entries?.Select(entry => new EditRow<T>(Guid.NewGuid(), entry)).ToArray() ?? [];

        private static EditRow<T>[] UpdateRow<T>(EditRow<T>[] rows, EditRow<T> row, T value) =>
            rows.Select(entry => entry.Id == row.Id ? row with { Value = value } : entry).ToArray();

        private static EditRow<T>[] RemoveRow<T>(EditRow<T>[] rows, Guid id) =>
            rows.Where(row => row.Id != id).ToArray();

        private static Element EditorChoice(string label, string[] labels, int selected, Action<int> change, bool busy) =>
            ComboBox(labels, selected >= 0 && selected < labels.Length ? selected : -1,
                    next => { if (next >= 0 && next < labels.Length) change(next); })
                .Set(control => control.Header = label).CornerRadius(Radius).AutomationName(label).HAlign(HorizontalAlignment.Stretch).IsEnabled(!busy);

        private static Element EditBox(string value, string label, Action<string> change, Action save, bool busy,
            bool multiline = false, int maxLength = 10000) =>
            TextBox(value, change, header: label).AutomationName(label).CornerRadius(Radius).IsEnabled(!busy)
                .Set(control =>
                {
                    control.AcceptsReturn = multiline;
                    if (multiline) control.TextWrapping = TextWrapping.Wrap;
                    control.MaxLength = maxLength;
                    EnterToSubmit.Bind(control, save);
                });

        private static Element SecretBox(UiText t, string value, string label, Action<string> change, Action save, bool busy,
            bool multiline = false, int maxLength = 0, bool readOnly = false) =>
            new ComponentElement(typeof(SecretInput), new SecretInputProps(t, label, value, change, save, busy, multiline, maxLength, readOnly))
                .WithKey(label);

        public static (int Id, string Field)[] LinkedFields(int type) => type switch
        {
            1 => [(100, "username"), (101, "password")],
            3 => [(300, "cardholderName"), (301, "expMonth"), (302, "expYear"),
                (303, "code"), (304, "brand"), (305, "number")],
            4 => [(400, "title"), (416, "firstName"), (401, "middleName"), (417, "lastName"), (418, "fullName"),
                (413, "username"), (409, "company"), (410, "email"), (411, "phone"), (412, "ssn"),
                (414, "passportNumber"), (415, "licenseNumber"), (402, "address1"), (403, "address2"),
                (404, "address3"), (405, "city"), (406, "state"), (407, "postalCode"), (408, "country")],
            _ => [],
        };

        public static string FieldLabel(UiText t, string name) =>
            t.GetOrDefault("Fields." + name, name);

        internal static readonly string[] BankAccountTypes = ["checking", "savings", "certificateOfDeposit", "lineOfCredit", "investmentBrokerage", "moneyMarket", "other"];

        public static string DisplayField(UiText t, string name, string value) => name == "accountType" ? value switch
        {
            "checking" => t.Get("Editor.Checking"), "savings" => t.Get("Editor.Savings"),
            "certificateOfDeposit" => t.Get("Editor.CertificateOfDeposit"), "lineOfCredit" => t.Get("Editor.LineOfCredit"),
            "investmentBrokerage" => t.Get("Editor.InvestmentBrokerage"), "moneyMarket" => t.Get("Editor.MoneyMarket"),
            "other" => t.Get("Common.Other"), _ => value,
        } : value;

    }

    private const string SecretMask = "••••••••";

    private static ButtonElement SecretVisibility(UiText t, bool visible, Action toggle) =>
        ActionGlyph(visible ? t.Get("Common.Hide") : t.Get("Common.Show"), visible ? AppIcons.EyeOff : AppIcons.Eye, toggle);

    private sealed record SecretInputProps(UiText Text, string Label, string Value, Action<string> Change, Action Submit,
        bool Busy, bool Multiline, int MaxLength = 0, bool ReadOnly = false);

    private sealed class SecretInput : Component<SecretInputProps>
    {
        public override Element Render()
        {
            var (visible, setVisible) = UseState(false);
            Element input = Props.Multiline
                ? TextBox(visible ? Props.Value : Props.Value.Length == 0 ? "" : SecretMask, visible ? Props.Change : null)
                    .AutomationName(Props.Label).Padding(10, 5, 40, 5)
                    .Set(control =>
                    {
                        control.IsReadOnly = !visible || Props.ReadOnly;
                        control.AcceptsReturn = visible;
                        control.TextWrapping = TextWrapping.Wrap;
                        control.MaxLength = Props.MaxLength;
                        EnterToSubmit.Bind(control, Props.Submit);
                    }).WithKey(visible ? "multiline-visible" : "multiline-hidden")
                : PasswordBox(Props.Value, Props.Change).AutomationName(Props.Label).Padding(10, 5, 40, 5).Set(control =>
                {
                    control.PasswordRevealMode = visible ? PasswordRevealMode.Visible : PasswordRevealMode.Hidden;
                    control.MaxLength = Props.MaxLength;
                    EnterToSubmit.Bind(control, Props.Submit);
                });
            return VStack(5, Body(Props.Label),
                Grid(columns: [GridSize.Star()], rows: [GridSize.Auto],
                    input.CornerRadius(Radius).IsEnabled(!Props.Busy),
                    SecretVisibility(Props.Text, visible, () => setVisible(!visible))
                        .IsEnabled(!Props.Busy).HAlign(HorizontalAlignment.Right).VAlign(VerticalAlignment.Top).Margin(0, 0, 3, 0)));
        }
    }
}
