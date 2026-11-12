using Bytewarden.Core;
using System.Security.Cryptography;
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
    private static Element ItemPane(string title, Element content, Element? headerAction, Element? footer) =>
        Surface(Grid(columns: [GridSize.Star()], rows: [GridSize.Auto, GridSize.Star(), GridSize.Auto],
            Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                Subtitle(title).VAlign(VerticalAlignment.Center).Grid(row: 0, column: 0),
                headerAction?.VAlign(VerticalAlignment.Center).Grid(row: 0, column: 1))
                .MinHeight(36).Grid(row: 0, column: 0),
            ScrollView(content).Margin(0, 10, 0, 0).Grid(row: 1, column: 0),
            footer?.Margin(0, 12, 0, 0).Grid(row: 2, column: 0)), 14);

    private sealed record EditorProps(UiText Text, VaultEditDraft Draft, IReadOnlyList<VaultFolder> Folders,
        bool Busy, Func<Func<Task>, CancellationToken, Task> RunSave, Action Cancel, GeneratorProps Generator, Action? AddAttachment,
        bool HasMasterPassword, VaultItems Vault, bool AllowPersonalOwnership, bool ReadOnly, Action Reconnect,
        VaultSession Session, Action<string, InfoBarSeverity> Notify, Action Committed);

    private sealed class VaultEditor : Component<EditorProps>
    {
        private sealed record EditRow<T>(Guid Id, T Value);

        private static readonly Dictionary<string, string> Chinese = new(StringComparer.Ordinal)
        {
            ["name"] = "名称", ["notes"] = "备注", ["username"] = "用户名", ["password"] = "密码",
            ["totp"] = "验证器密钥（TOTP）", ["uri"] = "主网址", ["cardholderName"] = "持卡人姓名",
            ["brand"] = "发卡品牌", ["number"] = "卡号", ["expMonth"] = "到期月", ["expYear"] = "到期年",
            ["code"] = "安全码", ["title"] = "称谓", ["firstName"] = "名", ["middleName"] = "中间名",
            ["lastName"] = "姓", ["fullName"] = "全名", ["company"] = "公司", ["email"] = "电子邮件", ["phone"] = "电话",
            ["ssn"] = "社会保障号码", ["passportNumber"] = "护照号码", ["licenseNumber"] = "驾照号码",
            ["address1"] = "地址 1", ["address2"] = "地址 2", ["address3"] = "地址 3", ["city"] = "城市",
            ["state"] = "州或省", ["postalCode"] = "邮编", ["country"] = "国家或地区",
            ["privateKey"] = "私钥", ["publicKey"] = "公钥", ["keyFingerprint"] = "密钥指纹",
            ["bankName"] = "银行名称", ["nameOnAccount"] = "账户持有人", ["accountType"] = "账户类型",
            ["accountNumber"] = "账号", ["routingNumber"] = "路由号码", ["branchNumber"] = "分行号码",
            ["pin"] = "PIN 码", ["swiftCode"] = "SWIFT 代码", ["iban"] = "IBAN", ["bankContactPhone"] = "银行联系电话",
            ["dateOfBirth"] = "出生日期", ["issuingCountry"] = "签发国家或地区", ["issuingState"] = "签发州或省",
            ["issueDate"] = "签发日期", ["expirationDate"] = "到期日期", ["issuingAuthority"] = "签发机关",
            ["licenseClass"] = "准驾车型", ["surname"] = "姓", ["givenName"] = "名", ["sex"] = "性别",
            ["birthPlace"] = "出生地点", ["nationality"] = "国籍", ["passportType"] = "护照类型",
            ["nationalIdentificationNumber"] = "国家身份号码",
        };

        public override Element Render()
        {
            var t = Props.Text;
            var window = UseWindow();
            var (attachments, setAttachments) = UseState(Array.Empty<StagedAttachment>());
            var (savedId, setSavedId) = UseState<Guid?>(null);
            var (uncertain, setUncertain) = UseState(false);
            var (localBusy, setLocalBusy) = UseState(false);
            var pending = UseRef<CancellationTokenSource?>(null);
            var (authorization, setAuthorization) = UseState<ItemAuthorizationRequest?>(null);
            var authorizationResult = UseRef<TaskCompletionSource<VaultItemAccess?>?>(null);
            UseEffect(() => () => pending.Current?.Cancel(), []);
            var busy = Props.Busy || localBusy;
            var inputBusy = busy || savedId is not null || uncertain;
            var (values, setValues) = UseState(Props.Draft.Fields);
            var latestValues = UseRef(Props.Draft.Fields);
            var (folder, setFolder) = UseState(Props.Draft.FolderId);
            var (favorite, setFavorite) = UseState(Props.Draft.Favorite ?? false);
            var (reprompt, setReprompt) = UseState(Props.Draft.RequireMasterPassword ?? false);
            var creating = Props.Draft.Id == Guid.Empty;
            var destinations = Props.Vault.Organizations.Where(owner => Props.Vault.Collections
                .Any(collection => collection.OrganizationId == owner.Id && collection.CanAddItems)).ToArray();
            var (organization, setOrganization) = UseState(Props.Draft.OrganizationId
                ?? (Props.AllowPersonalOwnership ? null : destinations.FirstOrDefault()?.Id));
            var (collections, setCollections) = UseState(UseMemo(() => new HashSet<Guid>(Props.Draft.CollectionIds ?? []), []));
            var ownerIds = new List<Guid?>();
            var ownerNames = new List<string>();
            if (Props.AllowPersonalOwnership || !creating && Props.Draft.OrganizationId is null)
            { ownerIds.Add(null); ownerNames.Add(t.Choose("我的密码库", "My vault")); }
            foreach (var owner in destinations) { ownerIds.Add(owner.Id); ownerNames.Add(owner.Name); }
            if (organization is { } current && !ownerIds.Contains(current))
            {
                ownerIds.Add(current);
                ownerNames.Add(Props.Vault.Organizations.FirstOrDefault(owner => owner.Id == current)?.Name ?? t.Choose("组织密码库", "Organization vault"));
            }
            var availableCollections = Props.Vault.Collections.Where(collection => collection.OrganizationId == organization && collection.CanAddItems).ToArray();
            var validDestination = !creating || (organization is null ? Props.AllowPersonalOwnership
                : collections.Count > 0 && collections.All(id => availableCollections.Any(collection => collection.Id == id)));
            var (generatorField, setGeneratorField) = UseState<string?>(null);
            var initialWebsites = UseMemo(() => Rows(Props.Draft.Websites), []);
            var initialFields = UseMemo(() => Rows(Props.Draft.CustomFields), []);
            var (websites, setWebsites) = UseState(initialWebsites);
            var (customFields, setCustomFields) = UseState(initialFields);
            var (removedPasskeys, setRemovedPasskeys) = UseState(UseMemo<IReadOnlySet<int>>(() => new HashSet<int>(), []));
            var activeFolder = Props.Folders.FirstOrDefault(entry => entry.Id == folder);
            var folderIds = new Guid?[] { null }.Concat(Props.Folders.Select(entry => (Guid?)entry.Id)).ToList();
            var folderLabels = new List<string> { t.Choose("无文件夹", "No folder") };
            folderLabels.AddRange(Props.Folders.Select(entry => entry.Name));
            if (folder is not null && activeFolder is null)
            {
                folderIds.Add(folder);
                folderLabels.Add(t.Choose("当前文件夹", "Current folder"));
            }

            VaultEditDraft CurrentDraft() => Props.Draft with
                {
                    Fields = latestValues.Current,
                    FolderId = folder,
                    Favorite = favorite,
                    RequireMasterPassword = reprompt,
                    OrganizationId = organization,
                    CollectionIds = creating ? collections.ToArray() : Props.Draft.CollectionIds,
                    Websites = Props.Draft.Type == 1 && (creating || !ReferenceEquals(websites, initialWebsites))
                        ? websites.Select(row => row.Value).ToArray() : null,
                    CustomFields = creating || !ReferenceEquals(customFields, initialFields)
                        ? customFields.Select(row => row.Value).ToArray() : null,
                    RemovedPasskeys = removedPasskeys,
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
                if (busy || Props.ReadOnly || uncertain || pending.Current is not null) return;
                if (savedId is null && (!validDestination || !VaultSession.AreItemFieldsValid(Props.Draft.Type, latestValues.Current)
                    || string.IsNullOrWhiteSpace(latestValues.Current.GetValueOrDefault("name")))) return;
                using var request = new CancellationTokenSource();
                pending.Current = request;
                setLocalBusy(true);
                Guid? writtenId = savedId;
                try
                {
                    await Props.RunSave(async () =>
                    {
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
                        await Props.Session.SyncAsync(request.Token);
                        var remaining = attachments.ToList();
                        foreach (var file in attachments)
                        {
                            request.Token.ThrowIfCancellationRequested();
                            file.Validate();
                            using var access = await Access(writtenId.Value, request.Token);
                            if (access is null) return;
                            await Props.Session.AddAttachmentAsync(writtenId.Value, file.Path, request.Token);
                            remaining.Remove(file);
                            setAttachments(remaining.ToArray());
                            await Props.Session.SyncAsync(request.Token);
                        }
                        request.Token.ThrowIfCancellationRequested();
                        Props.Notify(t.Choose("已保存。", "Saved."), InfoBarSeverity.Success);
                        Props.Cancel();
                    }, request.Token);
                }
                catch (VaultCreationUnconfirmedException)
                {
                    if (request.IsCancellationRequested) return;
                    setUncertain(true);
                    Props.Notify(t.Choose("创建结果未能确认。请同步并检查密码库，避免重复创建项目。",
                        "The creation result could not be confirmed. Sync and check the vault to avoid creating a duplicate."), InfoBarSeverity.Error);
                }
                catch (Exception error) when (error is VaultInputException or SendInputException or BitwardenException or HttpRequestException
                    or IOException or UnauthorizedAccessException or CryptographicException or FormatException or InvalidOperationException
                    or OperationCanceledException or System.Runtime.InteropServices.COMException)
                {
                    if (!request.IsCancellationRequested)
                        Props.Notify(writtenId is not null
                            ? t.Choose("项目已保存，但附件上传或后续同步未完成。请重试，或关闭后到编辑页继续。",
                                "The item was saved, but attachment upload or sync did not finish. Retry, or continue from its editor later.")
                            : t.Choose("无法保存，请检查填写内容、所选文件、权限和连接。", "Could not save. Check the fields, selected files, permissions, and connection."), InfoBarSeverity.Error);
                }
                finally
                {
                    pending.Current = null;
                    if (!request.IsCancellationRequested) setLocalBusy(false);
                }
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
                    if (await picker.PickSingleFileAsync() is not { } picked || request.IsCancellationRequested) return;
                    var file = StagedAttachment.FromPath(picked.Path);
                    if (attachments.Any(existing => existing.Name == file.Name || string.Equals(existing.Path, file.Path, StringComparison.OrdinalIgnoreCase)))
                    {
                        Props.Notify(t.Choose("已选择同名附件，请移除或重命名后重试。", "An attachment with this name is already selected. Remove or rename it first."), InfoBarSeverity.Error);
                        return;
                    }
                    setAttachments([.. attachments, file]);
                }
                catch (Exception error) when (error is VaultInputException or IOException or UnauthorizedAccessException or ArgumentException
                    or System.Runtime.InteropServices.COMException)
                {
                    if (!request.IsCancellationRequested)
                        Props.Notify(t.Choose("无法选择此附件。请选择可读取、非空且不超过 500 MB 的文件。",
                            "Could not select this attachment. Choose a readable, non-empty file up to 500 MB."), InfoBarSeverity.Error);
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
                    return EditorChoice(label, choices.Select(choice => choice.Length == 0 ? t.Choose("未指定", "Not specified")
                        : DisplayField(t, name, choice)).ToArray(), choices.IndexOf(value), index => Change(choices[index]), inputBusy);
                }
                if (VaultSession.IsSensitiveField(name))
                {
                    var secret = SecretBox(t, value, label, Change, Save, inputBusy, multiline: name == "privateKey",
                        maxLength: Props.Draft.Type >= 6 ? 1000 : 0);
                    return name == "password" ? VStack(6, secret.WithKey(generatorField == name ? "picker-open" : "picker-closed"),
                        IconButton(t.Choose("生成密码", "Generate password"), "\uE72C",
                            () => setGeneratorField(name))
                            .IsEnabled(!inputBusy)) : secret;
                }
                var field = EditBox(value, label, Change, Save, inputBusy,
                    multiline: name is "notes" or "publicKey", maxLength: name == "name" ? 200
                        : Props.Draft.Type >= 6 && name != "notes" ? 1000 : 10000);
                return Props.Draft.Type == 1 && name == "username" ? VStack(6, field,
                    IconButton(t.Choose("生成用户名", "Generate username"), "\uE72C",
                        () => setGeneratorField(name)).IsEnabled(!inputBusy)) : field;
            }

            var links = LinkedFields(Props.Draft.Type);
            var fieldTypes = links.Length == 0
                ? new[] { t.Choose("文本", "Text"), t.Choose("隐藏", "Hidden"), t.Choose("复选框", "Checkbox") }
                : [t.Choose("文本", "Text"), t.Choose("隐藏", "Hidden"), t.Choose("复选框", "Checkbox"), t.Choose("关联", "Linked")];
            var remove = t.Choose("移除", "Remove");
            var websiteLabel = t.Choose("网址", "Website URI");
            var matchLabel = t.Choose("匹配规则", "Match detection");
            var matchTypes = new[]
            {
                t.Choose("默认", "Default"), t.Choose("基础域名", "Base domain"), t.Choose("主机", "Host"),
                t.Choose("开头为", "Starts with"), t.Choose("完全匹配", "Exact"), t.Choose("正则表达式", "Regular expression"),
                t.Choose("从不", "Never"),
            };
            Element WebsiteRow(EditRow<VaultWebsite> row)
            {
                void Change(VaultWebsite value) => setWebsites(UpdateRow(websites, row, value));
                var primary = websites.FirstOrDefault()?.Id == row.Id;
                return Surface(VStack(8,
                    EditBox(row.Value.Address, primary ? t.Choose("主网址", "Primary website") : websiteLabel,
                        value => Change(row.Value with { Address = value }), Save, inputBusy),
                    HStack(8,
                        EditorChoice(matchLabel, matchTypes, (row.Value.Match ?? -1) + 1,
                            next => Change(row.Value with { Match = next == 0 ? null : next - 1 }), inputBusy),
                        !primary ? ActionGlyph(t.Choose("设为主网址", "Make primary website"), "\uE74A",
                            () => setWebsites([row, .. RemoveRow(websites, row.Id)]))
                            .IsEnabled(!inputBusy).VAlign(VerticalAlignment.Bottom) : null,
                        IconButton(remove, "\uE74D", () => setWebsites(RemoveRow(websites, row.Id)))
                            .IsEnabled(!inputBusy).VAlign(VerticalAlignment.Bottom))), 12)
                    .WithKey(row.Id.ToString("N"));
            }

            Element CustomFieldRow(EditRow<VaultCustomField> row)
            {
                var field = row.Value;
                var valueLabel = t.Choose("值", "Value");
                void Change(VaultCustomField value) => setCustomFields(UpdateRow(customFields, row, value));
                var linkIndex = Array.FindIndex(links, entry => entry.Id == field.LinkedId);
                var editor = field.Type switch
                {
                    VaultFieldType.Text => EditBox(field.Value, valueLabel, value => Change(field with { Value = value }), Save, inputBusy),
                    VaultFieldType.Hidden => SecretBox(t, field.Value, valueLabel, value => Change(field with { Value = value }), Save, inputBusy),
                    VaultFieldType.Boolean => CheckBox(field.Value.Equals("true", StringComparison.OrdinalIgnoreCase),
                        value => Change(field with { Value = value ? "true" : "false" }), valueLabel).IsEnabled(!inputBusy),
                    VaultFieldType.Linked => EditorChoice(t.Choose("关联到", "Link to"),
                        links.Select(entry => FieldLabel(t, entry.Field)).ToArray(), linkIndex,
                        index => Change(field with { LinkedId = links[index].Id }), inputBusy),
                    _ => Description(t.Choose("保留已有字段值", "Existing field value is preserved")),
                };
                return Surface(VStack(8,
                    EditBox(field.Name, t.Choose("字段名", "Field name"), name => Change(field with { Name = name }), Save, inputBusy),
                    HStack(8, EditorChoice(t.Choose("字段类型", "Field type"), fieldTypes, (int)field.Type, index =>
                    {
                        var type = (VaultFieldType)index;
                        if (type != field.Type)
                            Change(field with
                            {
                                Type = type,
                                Value = type == VaultFieldType.Boolean ? "false" : "",
                                LinkedId = type == VaultFieldType.Linked ? links[0].Id : null,
                            });
                    }, inputBusy), IconButton(remove, "\uE74D", () => setCustomFields(RemoveRow(customFields, row.Id)))
                        .IsEnabled(!inputBusy).VAlign(VerticalAlignment.Bottom)),
                    editor), 12).WithKey(row.Id.ToString("N"));
            }

            var options = VStack(10,
                Caption(t.Choose("组织方式", "Organization")).Foreground(Theme.SecondaryText),
                ownerIds.Count == 0 ? Description(t.Choose("没有可保存项目的密码库。请确认组织和集合权限。", "No vault is available for new items. Check organization and collection permissions."))
                    : EditorChoice(t.Choose("所有者", "Owner"), ownerNames.ToArray(), ownerIds.IndexOf(organization), index =>
                    {
                        setOrganization(ownerIds[index]); setCollections([]);
                    }, inputBusy || !creating),
                !creating || organization is null ? null : VStack(8,
                    BodyStrong(t.Choose("集合", "Collections")),
                    availableCollections.Length == 0 ? Description(t.Choose("此组织没有允许新增项目的集合。", "You cannot add items to any collection in this organization.")) : null,
                    VStack(8, availableCollections.Select(collection => (Element)CheckBox(collections.Contains(collection.Id), selected =>
                    {
                        var next = new HashSet<Guid>(collections);
                        if (selected) next.Add(collection.Id); else next.Remove(collection.Id);
                        setCollections(next);
                    }, collection.Name).IsEnabled(!inputBusy)).ToArray())),
                EditorChoice(t.Choose("文件夹", "Folder"), folderLabels.ToArray(), folderIds.IndexOf(folder),
                    index => setFolder(folderIds[index]), inputBusy),
                CheckBox(favorite, setFavorite, t.Choose("收藏", "Favorite")).IsEnabled(!inputBusy),
                CheckBox(reprompt, setReprompt, t.Choose("再次验证主密码", "Master password re-prompt"))
                    .IsEnabled(!inputBusy && Props.HasMasterPassword));
            var passkeys = Props.Draft.Id == Guid.Empty ? null : Props.Draft.Passkeys;
            var fields = values.Keys.Where(name => name is not ("name" or "notes" or "uri")).Select(name => Field(name).WithKey(name)).ToArray();
            var kind = ItemKind(t, Props.Draft.Type);
            var title = Props.Draft.Id == Guid.Empty
                ? t.Choose($"新增{kind}", $"New {kind.ToLowerInvariant()}")
                : t.Choose($"编辑{kind}", $"Edit {kind.ToLowerInvariant()}");
            var attachmentRows = attachments.Select(file => Surface(Grid(
                columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                VStack(3, BodyStrong(file.Name).TextWrapping(),
                    Caption(t.Choose($"{file.Length:N0} 字节 · 待上传", $"{file.Length:N0} bytes · Pending upload"))
                        .Foreground(Theme.SecondaryText)).Grid(row: 0, column: 0),
                ActionGlyph(t.Choose($"移除附件 {file.Name}", $"Remove attachment {file.Name}"), "\uE74D",
                    () => setAttachments(attachments.Where(value => value.Id != file.Id).ToArray()))
                    .IsEnabled(!busy).VAlign(VerticalAlignment.Center).Grid(row: 0, column: 1)), 12).WithKey(file.Id.ToString("N"))).ToArray();
            var content = VStack(16,
                Border(Surface(VStack(8,
                    Description(t.Choose("离线期间保留未保存的编辑内容，重新连接后可保存。", "Your unsaved edits are retained while offline. Reconnect to save them.")),
                    IconButton(t.Choose("重新连接", "Reconnect"), "\uE895", Props.Reconnect).IsEnabled(!busy))))
                    .IsVisible(Props.ReadOnly)
                    .WithKey("offline-edit-notice"),
                Border(Surface(Description(uncertain
                    ? t.Choose("创建结果未确认，请关闭此面板后同步并检查密码库。再次保存已停用，以避免重复创建。",
                        "The creation result is unconfirmed. Close this panel, sync and check the vault. Saving again is disabled to avoid duplicates.")
                    : t.Choose("项目已保存。可继续上传剩余附件或重试同步；关闭只会放弃尚未上传的文件。",
                        "The item is saved. Continue uploading remaining files or retry sync; closing only discards files that have not been uploaded."))))
                    .IsVisible(savedId is not null || uncertain).WithKey("editor-save-status"),
                Field("name").WithKey("name"),
                fields.Length == 0 ? null : VStack(12, fields),
                Props.Draft.Type == 1 ? VStack(8,
                    BodyStrong(t.Choose("网站和应用", "Websites and apps")),
                    VStack(8, websites.Select(WebsiteRow).ToArray()),
                    IconButton(t.Choose("添加网址", "Add website"), "\uE710",
                        () => setWebsites([.. websites, new(Guid.NewGuid(), new(""))])).IsEnabled(!inputBusy)) : null,
                passkeys is not { Count: > 0 } ? null : VStack(8, BodyStrong(t.Choose("通行密钥", "Passkeys")),
                    Description(t.Choose("选中的通行密钥将在保存时删除。", "Selected passkeys will be removed when you save.")),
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
                        }, t.Choose($"删除通行密钥 {name}", $"Remove passkey {name}")).IsEnabled(!inputBusy);
                    }).ToArray())),
                options, Field("notes"),
                VStack(8, BodyStrong(t.Choose("自定义字段", "Custom fields")),
                    VStack(8, customFields.Select(CustomFieldRow).ToArray()),
                    IconButton(t.Choose("添加字段", "Add field"), "\uE710",
                        () => setCustomFields([.. customFields, new(Guid.NewGuid(), new(""))])).IsEnabled(!inputBusy)),
                !creating ? Props.AddAttachment is null ? null : IconButton(t.Choose("添加附件", "Add attachment"), "\uE723", Props.AddAttachment)
                    .IsEnabled(!busy && !Props.ReadOnly && savedId is null)
                    : VStack(8, BodyStrong(t.Choose("附件", "Attachments")),
                        Description(t.Choose("保存项目后加密上传，单个文件不超过 500 MB。服务器和账户限制仍然适用。",
                            "Files are encrypted and uploaded after the item is saved. Up to 500 MB per file; server and account limits still apply.")),
                        VStack(6, attachmentRows),
                        IconButton(t.Choose("添加附件", "Add attachment"), "\uE723", PickAttachment).IsEnabled(!busy && !Props.ReadOnly && !uncertain)));
            var saveLabel = savedId is null ? t.Choose("保存", "Save") : attachments.Length > 0
                ? t.Choose("重试上传", "Retry upload") : t.Choose("完成", "Finish");
            var pane = ItemPane(title, content, busy ? BusyRing() : null,
                HStack(8,
                    Button(savedId is not null || uncertain ? t.Choose("关闭", "Close") : t.Choose("取消", "Cancel"), Props.Cancel)
                        .AutomationName(savedId is not null || uncertain ? t.Choose("关闭", "Close") : t.Choose("取消", "Cancel"))
                        .CornerRadius(Radius).IsEnabled(!busy),
                    IconButton(saveLabel, "\uE74E", Save).AccentButton()
                    .IsEnabled(!busy && !Props.ReadOnly && !uncertain && (savedId is not null || validDestination
                        && VaultSession.AreItemFieldsValid(Props.Draft.Type, values) && !string.IsNullOrWhiteSpace(values.GetValueOrDefault("name")))))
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
                authorization is null ? null : new ComponentElement(typeof(ItemAuthorizationDialog),
                    new ItemAuthorizationProps(t, Props.Session, authorization, Props.Generator.Theme, () =>
                    {
                        authorizationResult.Current?.TrySetResult(null);
                        setAuthorization(null);
                    })));
        }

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
            bool multiline = false, int maxLength = 0) => new ComponentElement(typeof(SecretInput), new SecretInputProps(t, label, value, change, save, busy, multiline, maxLength))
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
            t.Choose(Chinese.GetValueOrDefault(name, name), Label(name));

        internal static readonly string[] BankAccountTypes = ["checking", "savings", "certificateOfDeposit", "lineOfCredit", "investmentBrokerage", "moneyMarket", "other"];

        public static string DisplayField(UiText t, string name, string value) => name == "accountType" ? value switch
        {
            "checking" => t.Choose("支票账户", "Checking"), "savings" => t.Choose("储蓄账户", "Savings"),
            "certificateOfDeposit" => t.Choose("定期存款", "Certificate of deposit"), "lineOfCredit" => t.Choose("信用额度", "Line of credit"),
            "investmentBrokerage" => t.Choose("投资与证券账户", "Investment / brokerage"), "moneyMarket" => t.Choose("货币市场账户", "Money market"),
            "other" => t.Choose("其他", "Other"), _ => value,
        } : value;

        private static string Label(string name) => name switch
        {
            "uri" => "Primary website",
            "totp" => "Authenticator key (TOTP)",
            "ssn" => "Social security number",
            "pin" => "PIN", "iban" => "IBAN", "swiftCode" => "SWIFT code",
            _ => char.ToUpperInvariant(name[0]) + string.Concat(name.Skip(1)
                .Select(character => char.IsUpper(character) ? $" {char.ToLowerInvariant(character)}" : character.ToString())),
        };
    }

    private const string SecretMask = "••••••••";

    private static ButtonElement SecretVisibility(UiText t, bool visible, Action toggle) =>
        ActionGlyph(visible ? t.Choose("隐藏", "Hide") : t.Choose("显示", "Show"), visible ? "\uED1A" : "\uE890", toggle);

    private sealed record SecretInputProps(UiText Text, string Label, string Value, Action<string> Change, Action Submit,
        bool Busy, bool Multiline, int MaxLength = 0);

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
                        control.IsReadOnly = !visible;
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
