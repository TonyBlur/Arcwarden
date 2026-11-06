using Bytewarden.Core;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Xaml;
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

    private sealed record EditorProps(UiText Text, VaultEditDraft Draft, bool Busy, Action<VaultEditDraft> Save, Action Cancel);

    private sealed class VaultEditor : Component<EditorProps>
    {
        private static readonly Dictionary<string, string> Chinese = new(StringComparer.Ordinal)
        {
            ["name"] = "名称", ["notes"] = "备注", ["username"] = "用户名", ["password"] = "密码",
            ["totp"] = "验证器密钥（TOTP）", ["uri"] = "主网址", ["cardholderName"] = "持卡人姓名",
            ["brand"] = "发卡品牌", ["number"] = "卡号", ["expMonth"] = "到期月", ["expYear"] = "到期年",
            ["code"] = "安全码", ["title"] = "称谓", ["firstName"] = "名", ["middleName"] = "中间名",
            ["lastName"] = "姓", ["company"] = "公司", ["email"] = "电子邮件", ["phone"] = "电话",
            ["ssn"] = "社会保障号码", ["passportNumber"] = "护照号码", ["licenseNumber"] = "驾照号码",
            ["address1"] = "地址 1", ["address2"] = "地址 2", ["address3"] = "地址 3", ["city"] = "城市",
            ["state"] = "州或省", ["postalCode"] = "邮编", ["country"] = "国家或地区",
            ["privateKey"] = "私钥", ["publicKey"] = "公钥", ["keyFingerprint"] = "密钥指纹",
        };

        public override Element Render()
        {
            var t = Props.Text;
            var (values, setValues) = UseState(Props.Draft.Fields);
            void Save()
            {
                if (!Props.Busy) Props.Save(Props.Draft with { Fields = values });
            }

            var fields = values.Select(field =>
            {
                var name = field.Key;
                var label = t.Choose(Chinese.GetValueOrDefault(name, name), Label(name));
                void Change(string next)
                {
                    var updated = new Dictionary<string, string>(values) { [name] = next };
                    setValues(updated);
                }
                if (name is "password" or "totp" or "number" or "code" or "ssn" or "passportNumber" or "licenseNumber")
                    return (Element)PasswordBox(field.Value, Change).Header(label).AutomationName(label).CornerRadius(Radius).IsEnabled(!Props.Busy)
                        .Set(control => EnterToSubmit.Bind(control, Save));
                return TextBox(field.Value, Change, header: label).CornerRadius(Radius).IsEnabled(!Props.Busy)
                    .Set(control =>
                    {
                        control.AcceptsReturn = name is "notes" or "privateKey" or "publicKey";
                        if (control.AcceptsReturn) control.TextWrapping = TextWrapping.Wrap;
                        control.MaxLength = name == "name" ? 200 : 10000;
                        EnterToSubmit.Bind(control, Save);
                    });
            }).ToArray();
            var kind = ItemKind(t, Props.Draft.Type);
            var title = Props.Draft.Id == Guid.Empty
                ? t.Choose($"新增{kind}", $"New {kind.ToLowerInvariant()}")
                : t.Choose($"编辑{kind}", $"Edit {kind.ToLowerInvariant()}");
            return ItemPane(title, VStack(12, fields), Props.Busy ? BusyRing() : null,
                HStack(8,
                    Button(t.Choose("取消", "Cancel"), Props.Cancel).AutomationName(t.Choose("取消", "Cancel"))
                        .CornerRadius(Radius).IsEnabled(!Props.Busy),
                    IconButton(t.Choose("保存", "Save"), "\uE74E", Save).AccentButton().IsEnabled(!Props.Busy))
                    .HAlign(HorizontalAlignment.Right));
        }

        private static string Label(string name) => name switch
        {
            "uri" => "Primary website",
            "totp" => "Authenticator key (TOTP)",
            "ssn" => "Social security number",
            _ => char.ToUpperInvariant(name[0]) + string.Concat(name.Skip(1)
                .Select(character => char.IsUpper(character) ? $" {char.ToLowerInvariant(character)}" : character.ToString())),
        };
    }
}
