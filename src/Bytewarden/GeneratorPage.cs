using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Bytewarden.Core;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Reactor.Hooks;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using static Microsoft.UI.Reactor.Factories;

namespace Bytewarden;

internal sealed partial class VaultWindow
{
    private sealed record GeneratorProps(UiText Text, Action<string> Copy, Action<string, InfoBarSeverity> Notify,
        GeneratorHistory History, ElementTheme Theme, Action<string>? UsePassword = null, Action? Close = null);

    private sealed class GeneratorPage : Component<GeneratorProps>
    {
        private const string Uppercase = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        private const string Lowercase = "abcdefghijklmnopqrstuvwxyz";
        private const string Numbers = "0123456789";
        private const string Symbols = "!@#$%^&*()-_=+[]{}:,.?";
        private const string Similar = "Il1O0o|";
        private static readonly Lazy<string[]> Words = new(() => File.ReadLines(Program.AssetPath("EffWords.txt"))
            .Where(line => line.Length > 0 && !line.StartsWith('#')).ToArray());
        private static readonly HttpClient Aliases = new(new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false })
        {
            Timeout = TimeSpan.FromSeconds(20),
        };

        public override Element Render()
        {
            var t = Props.Text;
            var picker = Props.UsePassword is not null;
            var (mode, setMode) = UseState(0);
            var (length, setLength) = UseState(20);
            var (wordCount, setWordCount) = UseState(6);
            var (separator, setSeparator) = UseState("-");
            var (upper, setUpper) = UseState(true);
            var (lower, setLower) = UseState(true);
            var (numbers, setNumbers) = UseState(true);
            var (symbols, setSymbols) = UseState(true);
            var (minNumbers, setMinNumbers) = UseState(1);
            var (minSymbols, setMinSymbols) = UseState(1);
            var (avoidSimilar, setAvoidSimilar) = UseState(true);
            var (phraseCaps, setPhraseCaps) = UseState(false);
            var (phraseNumber, setPhraseNumber) = UseState(false);
            var (userCaps, setUserCaps) = UseState(false);
            var (userNumber, setUserNumber) = UseState(false);
            var (usernameMode, setUsernameMode) = UseState(0);
            var (email, setEmail) = UseState("");
            var (domain, setDomain) = UseState("");
            var (value, setValue) = UseState("");
            var (history, showHistory) = UseState(false);
            var (busy, setBusy) = UseState(false);
            var token = this.UseElementRef<PasswordBox>();
            var request = UseRef<CancellationTokenSource?>(null);
            UseEffect(() => () => request.Current?.Cancel(), []);
            object recipe = mode switch
            {
                0 => (mode, length, upper, lower, numbers, symbols, minNumbers, minSymbols, avoidSimilar),
                1 => (mode, wordCount, separator, phraseCaps, phraseNumber),
                _ => (mode, usernameMode, userCaps, userNumber),
            };
            UseEffect(() =>
            {
                if (mode == 2 && usernameMode != 0) setValue("");
                else Generate();
            }, recipe);

            void Store(string generated)
            {
                Props.History.Add(generated);
                setValue(generated);
            }

            void Generate()
            {
                if (request.Current is not null) return;
                try
                {
                    switch (mode)
                    {
                        case 0:
                            Store(RandomPassword(length, upper, lower, numbers, symbols, minNumbers, minSymbols, avoidSimilar));
                            break;
                        case 1:
                            var words = Enumerable.Range(0, wordCount).Select(_ => FormatWord(RandomWord(), phraseCaps)).ToArray();
                            if (phraseNumber) words[RandomNumberGenerator.GetInt32(words.Length)] += RandomNumberGenerator.GetInt32(10);
                            Store(string.Join(separator, words));
                            break;
                        case 2 when usernameMode == 0:
                            var word = FormatWord(RandomWord(), userCaps);
                            Store(userNumber ? word + RandomNumberGenerator.GetInt32(10000).ToString("D4") : word);
                            break;
                        case 2 when usernameMode == 1:
                            var address = email.Trim();
                            if (!AccountProfile.IsEmailValid(address)) throw new VaultInputException();
                            var at = address.LastIndexOf('@');
                            Store(address[..at].Split('+', 2)[0] + "+" + RandomTag() + address[at..]);
                            break;
                        case 2 when usernameMode == 2:
                            var host = domain.Trim();
                            if (Uri.CheckHostName(host) != UriHostNameType.Dns || !host.Contains('.') ||
                                !AccountProfile.IsEmailValid("test@" + host)) throw new VaultInputException();
                            Store(RandomTag() + "@" + host);
                            break;
                        default:
                            _ = CreateAlias();
                            break;
                    }
                }
                catch (Exception error) when (error is VaultInputException or IOException or UnauthorizedAccessException)
                {
                    setValue("");
                    Props.Notify(t.Choose("请检查生成选项和填写的地址。", "Check the generator options and address."), InfoBarSeverity.Error);
                }
            }

            async Task CreateAlias()
            {
                var apiKey = token.Current?.Password.Trim();
                if (string.IsNullOrEmpty(apiKey))
                {
                    Props.Notify(t.Choose("请输入 SimpleLogin API 密钥。", "Enter a SimpleLogin API key."), InfoBarSeverity.Error);
                    return;
                }
                using var source = new CancellationTokenSource();
                request.Current = source;
                setBusy(true);
                try
                {
                    using var message = new HttpRequestMessage(HttpMethod.Post, "https://app.simplelogin.io/api/alias/random/new")
                    {
                        Content = new StringContent("{}", Encoding.UTF8, "application/json"),
                    };
                    if (!message.Headers.TryAddWithoutValidation("Authentication", apiKey)) throw new HttpRequestException();
                    using var response = await Aliases.SendAsync(message, source.Token);
                    response.EnsureSuccessStatusCode();
                    using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync(source.Token));
                    if (document.RootElement.TryGetProperty("alias", out var alias) && alias.GetString() is { } created &&
                        AccountProfile.IsEmailValid(created)) Store(created);
                    else throw new FormatException();
                }
                catch (Exception error) when (error is HttpRequestException or JsonException or FormatException or OperationCanceledException)
                {
                    if (!source.IsCancellationRequested)
                        Props.Notify(t.Choose("无法创建 SimpleLogin 别名。", "Could not create a SimpleLogin alias."), InfoBarSeverity.Error);
                }
                finally
                {
                    request.Current = null;
                    if (!source.IsCancellationRequested) setBusy(false);
                }
            }

            var types = new[] { t.Choose("密码", "Password"), t.Choose("密码短语", "Passphrase"), t.Choose("用户名", "Username") };
            if (picker) types = types[..2];
            GridSize[] columns = picker ? [GridSize.Star(), GridSize.Star()] : [GridSize.Star(), GridSize.Star(), GridSize.Star()];
            var tabs = Grid(columns: columns, rows: [GridSize.Auto],
                types.Select((name, index) =>
                {
                    var active = mode == index;
                    return Button(name, () => setMode(index)).AutomationName(name).CornerRadius(Radius).SubtleButton()
                        .Background(Theme.Ref(active ? "SubtleFillColorSecondaryBrush" : "SubtleFillColorTransparentBrush"))
                        .WithBorder(Theme.Ref(active ? "AccentFillColorDefaultBrush" : "CardStrokeColorDefaultBrush"))
                        .HAlign(HorizontalAlignment.Stretch).IsEnabled(!busy).Grid(row: 0, column: index).WithKey(index.ToString());
                }).ToArray()) with { ColumnSpacing = 4 };
            var result = Surface(Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto, GridSize.Auto],
                TextBox(value).Set(control =>
                {
                    control.IsReadOnly = true;
                    control.TextWrapping = TextWrapping.Wrap;
                    control.FontFamily = new FontFamily("Cascadia Mono, Consolas");
                }).CornerRadius(Radius).AutomationName(t.Choose("生成结果", "Generated value")).Grid(row: 0, column: 0),
                HStack(8, busy ? BusyRing() : ActionGlyph(t.Choose("重新生成", "Regenerate"), "\uE895", Generate),
                        ActionGlyph(t.Choose("复制", "Copy"), "\uE8C8", () => Props.Copy(value)).IsEnabled(value.Length > 0))
                    .Margin(12, 0, 0, 0).VAlign(VerticalAlignment.Center).Grid(row: 0, column: 1),
                value.Length == 0 ? null : Caption(t.Choose($"长度 · {value.Length}", $"Length · {value.Length}"))
                    .Margin(0, 5, 0, 0).Grid(row: 1, column: 0)));

            Element options = mode switch
            {
                0 => VStack(12, Number(t.Choose("长度", "Length"), length, 5, 128, setLength),
                    Description(t.Choose("使用至少 14 个字符可生成更强的密码。", "Use at least 14 characters for a stronger password.")),
                    CheckBox(upper, setUpper, t.Choose("大写字母 A–Z", "Uppercase A–Z")),
                    CheckBox(lower, setLower, t.Choose("小写字母 a–z", "Lowercase a–z")),
                    CheckBox(numbers, setNumbers, t.Choose("数字 0–9", "Numbers 0–9")),
                    CheckBox(symbols, setSymbols, t.Choose("符号 !@#$…", "Symbols !@#$…")),
                    HStack(10, Number(t.Choose("最少数字", "Minimum digits"), minNumbers, 0, length, setMinNumbers).IsEnabled(numbers),
                        Number(t.Choose("最少符号", "Minimum symbols"), minSymbols, 0, length, setMinSymbols).IsEnabled(symbols)),
                    CheckBox(avoidSimilar, setAvoidSimilar, t.Choose("避免易混淆的字符", "Avoid ambiguous characters"))),
                1 => VStack(12, Number(t.Choose("单词个数", "Number of words"), wordCount, 3, 20, setWordCount),
                    TextBox(separator, setSeparator, header: t.Choose("单词分隔符", "Word separator")).CornerRadius(Radius)
                        .Set(control => { control.MaxLength = 4; EnterToSubmit.Bind(control, Generate); }),
                    CheckBox(phraseCaps, setPhraseCaps, t.Choose("首字母大写", "Capitalize words")),
                    CheckBox(phraseNumber, setPhraseNumber, t.Choose("包含数字", "Include number"))),
                _ => VStack(12,
                    ComboBox([t.Choose("随机单词", "Random word"), t.Choose("附加地址电子邮箱", "Plus addressed email"),
                            t.Choose("Catch-all 电子邮箱", "Catch-all email"), t.Choose("转发电子邮件别名", "Forwarded email alias")],
                        usernameMode, next => { if (next is >= 0 and <= 3) setUsernameMode(next); })
                        .Header(t.Choose("用户名类型", "Username type")).CornerRadius(Radius).IsEnabled(!busy),
                    usernameMode switch
                    {
                        0 => VStack(10, CheckBox(userCaps, setUserCaps, t.Choose("首字母大写", "Capitalize word")),
                            CheckBox(userNumber, setUserNumber, t.Choose("包含数字", "Include number"))),
                        1 => TextBox(email, setEmail, header: t.Choose("电子邮箱", "Email address"))
                            .CornerRadius(Radius).Set(control => EnterToSubmit.Bind(control, Generate)),
                        2 => TextBox(domain, setDomain, header: t.Choose("域名", "Domain"))
                            .CornerRadius(Radius).Set(control => EnterToSubmit.Bind(control, Generate)),
                        _ => VStack(10, Description(t.Choose("使用 SimpleLogin 创建转发别名。", "Create a forwarded alias through SimpleLogin.")),
                            PasswordBox().Header("SimpleLogin API key").Ref(token).CornerRadius(Radius).IsEnabled(!busy)
                                .Set(control => EnterToSubmit.Bind(control, Generate))),
                    }),
            };

            var historyRows = history ? Props.History.Read() : [];
            var historyTitle = t.Choose("生成器历史记录", "Generator history");
            var historyContent = VStack(8,
                Description(t.Choose("历史记录在锁定密码库或退出应用时清除。", "History clears when the vault locks or the app exits.")),
                historyRows.Length == 0 ? Body(t.Choose("暂无记录。", "No history yet.")) :
                ScrollView(VStack(6, historyRows.Select(item =>
                    Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                        VStack(2, Body(item.Value).TextWrapping(), Caption(item.When.ToString("g"))).Grid(row: 0, column: 0),
                        ActionGlyph(t.Choose("复制", "Copy"), "\uE8C8", () => Props.Copy(item.Value)).Grid(row: 0, column: 1))
                        .WithKey(item.Id.ToString())).ToArray())).MaxHeight(340));
            if (picker)
            {
                var content = ScrollView(VStack(14, tabs, result, Subtitle(t.Choose("选项", "Options")), Surface(options)))
                    .MaxHeight(420);
                return (ContentDialog(t.Choose("密码生成器", "Password generator"), content,
                    t.Choose("使用此密码", "Use this password")).Closed(result =>
                    {
                        if (result == ContentDialogResult.Primary && value.Length > 0) Props.UsePassword?.Invoke(value);
                        Props.Close?.Invoke();
                    }) with
                    {
                        IsOpen = true,
                        IsPrimaryButtonEnabled = value.Length > 0 && !busy,
                        CloseButtonText = t.Choose("取消", "Cancel"),
                        DefaultButton = ContentDialogButton.None,
                    }).Set((Microsoft.UI.Xaml.Controls.ContentDialog dialog) =>
                    {
                        dialog.RequestedTheme = Props.Theme;
                        dialog.MinWidth = 420;
                        if (Application.Current.Resources.TryGetValue("AccentButtonStyle", out var accent) && accent is Style style)
                            dialog.PrimaryButtonStyle = style;
                    });
            }

            return ScrollView(VStack(16, Title(t.Choose("生成器", "Generator")), tabs, result,
                Subtitle(t.Choose("选项", "Options")), Surface(options),
                Button(Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                        HStack(7, Glyph("\uE81C"), ActionLabel(historyTitle)).Grid(row: 0, column: 0),
                        Glyph("\uE76C", 12).Grid(row: 0, column: 1)), () => showHistory(true))
                    .SubtleButton().CornerRadius(Radius).AutomationName(historyTitle).Padding(20)
                    .HAlign(HorizontalAlignment.Stretch).HorizontalContentAlignment(HorizontalAlignment.Stretch)
                    .Background(Theme.Ref("CardBackgroundFillColorDefaultBrush"))
                    .WithBorder(Theme.Ref("CardStrokeColorDefaultBrush")),
                history ? (ContentDialog(historyTitle, historyContent, "").Closed(_ => showHistory(false)) with
                    { IsOpen = true, CloseButtonText = t.Choose("关闭", "Close") })
                    .Set((Microsoft.UI.Xaml.Controls.ContentDialog dialog) => dialog.RequestedTheme = Props.Theme) : null)
                .MaxWidth(660).HAlign(HorizontalAlignment.Stretch).Padding(24));
        }

        private static NumberBoxElement Number(string label, int value, int min, int max, Action<int> change) =>
            NumberBox(value, next => { if (next >= min && next <= max) change((int)next); }, label)
                .Set(control => { control.Minimum = min; control.Maximum = max; control.SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Inline; })
                .AutomationName(label);

        private static string FormatWord(string word, bool uppercase) => uppercase ? char.ToUpperInvariant(word[0]) + word[1..] : word;
        private static string RandomTag() => Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(6));
        private static string RandomWord()
        {
            var words = Words.Value;
            if (words.Length != 7776) throw new InvalidDataException();
            return words[RandomNumberGenerator.GetInt32(words.Length)];
        }

        private static string RandomPassword(int length, bool upper, bool lower, bool digits, bool symbols, int minDigits,
            int minSymbols, bool avoidSimilar)
        {
            string Allowed(string group) => avoidSimilar ? string.Concat(group.Where(character => !Similar.Contains(character))) : group;
            var groups = new[] { (upper, Uppercase, 1), (lower, Lowercase, 1), (digits, Numbers, minDigits), (symbols, Symbols, minSymbols) }
                .Where(group => group.Item1).Select(group => (Alphabet: Allowed(group.Item2), Minimum: group.Item3)).ToArray();
            if (groups.Length == 0 || groups.Sum(group => group.Minimum) > length) throw new VaultInputException();

            var result = new char[length];
            var offset = 0;
            foreach (var group in groups)
                for (var count = 0; count < group.Minimum; count++)
                    result[offset++] = group.Alphabet[RandomNumberGenerator.GetInt32(group.Alphabet.Length)];
            var alphabet = string.Concat(groups.Select(group => group.Alphabet));
            while (offset < length) result[offset++] = alphabet[RandomNumberGenerator.GetInt32(alphabet.Length)];
            for (var index = length - 1; index > 0; index--)
            {
                var other = RandomNumberGenerator.GetInt32(index + 1);
                (result[index], result[other]) = (result[other], result[index]);
            }
            return new string(result);
        }
    }
}
