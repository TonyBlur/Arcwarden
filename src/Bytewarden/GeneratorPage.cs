using System.Security.Cryptography;
using System.Text.Json;
using Bytewarden.Core;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Reactor.Hooks;
using Microsoft.UI.Reactor.Input;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using static Microsoft.UI.Reactor.Factories;

namespace Bytewarden;

internal sealed partial class VaultWindow
{
    private sealed record GeneratorProps(UiText Text, Action<string> Copy, Action<string, InfoBarSeverity> Notify,
        GeneratorHistory History, ElementTheme Theme, Action<string>? UsePassword = null, Action? Close = null,
        VaultSession? Session = null, AliasSettingsStore? AliasSettings = null, Action<string>? UseUsername = null, Uri? Website = null,
        GeneratorOptionsStore? OptionsStore = null);

    private sealed class GeneratorPage : Component<GeneratorProps>
    {
        private const string Uppercase = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        private const string Lowercase = "abcdefghijklmnopqrstuvwxyz";
        private const string Numbers = "0123456789";
        private const string Symbols = "!@#$%^&*()-_=+[]{}:,.?";
        private const string Similar = "Il1O0o|";
        private static readonly Lazy<string[]> Words = new(() => File.ReadLines(Program.AssetPath("EffWords.txt"))
            .Where(line => line.Length > 0 && !line.StartsWith('#')).ToArray());
        private static readonly EmailAliasClient Aliases = new();
        private static readonly string[] AliasProviderNames = ["SimpleLogin", "Addy.io", "Firefox Relay", "Fastmail", "Forward Email", "DuckDuckGo"];
        private sealed record AliasSettingsSummary(AliasProvider Provider, string Endpoint, bool Trusted);
        private readonly record struct AddressRecipe(bool PlusAddress, string Target, string? Website);

        public override Element Render()
        {
            var t = Props.Text;
            var usernamePicker = Props.UseUsername is not null;
            var picker = Props.UsePassword is not null || usernamePicker;
            var session = Props.Session;
            var optionsStore = Props.OptionsStore;
            var (options, setOptions) = UseState(GeneratorOptions.Default);
            var latestOptions = UseRef(options);
            var (optionsReady, setOptionsReady) = UseState(session is null || optionsStore is null);
            var alive = UseRef(true);
            UseEffect(() => () => { alive.Current = false; }, []);
            UseEffect(() =>
            {
                if (session is not { IsUnlocked: true } || optionsStore is null) return () => { };
                var source = new CancellationTokenSource();
                var cancellation = source.Token;
                _ = LoadOptionsAsync();
                return () => { source.Cancel(); source.Dispose(); };

                async Task LoadOptionsAsync()
                {
                    try
                    {
                        if (await optionsStore.LoadAsync(session, cancellation) is { } saved && !cancellation.IsCancellationRequested)
                        {
                            latestOptions.Current = saved;
                            setOptions(saved);
                        }
                    }
                    catch (Exception error) when (error is IOException or UnauthorizedAccessException or CryptographicException
                        or FormatException or JsonException or BitwardenException or OperationCanceledException)
                    {
                        if (!cancellation.IsCancellationRequested && session.IsUnlocked)
                            Props.Notify(t.Choose("无法读取已保存的生成器选项。", "Could not read saved generator options."), InfoBarSeverity.Warning);
                    }
                    finally { if (!cancellation.IsCancellationRequested) setOptionsReady(true); }
                }
            }, session, optionsStore);

            void UpdateOptions(Func<GeneratorOptions, GeneratorOptions> change)
            {
                var next = change(latestOptions.Current).Normalize();
                if (next == latestOptions.Current) return;
                latestOptions.Current = next;
                setOptions(next);
                if (session is { IsUnlocked: true } && optionsStore is not null) _ = SaveOptionsAsync(next);
            }

            async Task SaveOptionsAsync(GeneratorOptions next)
            {
                try { await optionsStore!.SaveAsync(session!, next); }
                catch (Exception error) when (error is IOException or UnauthorizedAccessException or CryptographicException or BitwardenException)
                {
                    if (alive.Current && session!.IsUnlocked && latestOptions.Current == next)
                        Props.Notify(t.Choose("无法保存生成器选项。", "Could not save generator options."), InfoBarSeverity.Warning);
                }
            }

            var mode = usernamePicker ? 2 : picker ? options.PasswordTab : options.StandaloneTab;
            var usernameMode = options.UsernameType;
            var provider = options.AliasProvider;
            var accountEmail = session?.CacheAccount.Email ?? "";
            var accountDomain = accountEmail[(accountEmail.LastIndexOf('@') + 1)..];
            var email = options.PlusEmail ?? accountEmail;
            var domain = options.CatchAllDomain ?? accountDomain;

            void SelectTab(int index) => UpdateOptions(current => index == 2
                ? current with { StandaloneTab = index }
                : current with { PasswordTab = index, StandaloneTab = picker && current.StandaloneTab == 2 ? 2 : index });
            void SetEmail(string value) => UpdateOptions(current => value == (current.PlusEmail ?? accountEmail)
                ? current : current with { PlusEmail = value });
            void SetDomain(string value) => UpdateOptions(current => value == (current.CatchAllDomain ?? accountDomain)
                ? current : current with { CatchAllDomain = value });
            var separatorInput = this.UseElementRef<TextBox>();
            var emailInput = this.UseElementRef<TextBox>();
            var domainInput = this.UseElementRef<TextBox>();
            var generatedFor = UseRef<AddressRecipe?>(null);
            var pendingAddress = UseRef<CancellationTokenSource?>(null);
            var (aliasDomain, setAliasDomain) = UseState("");
            var (aliasServer, setAliasServer) = UseState("");
            var (savedAlias, setSavedAlias) = UseState<AliasSettingsSummary?>(null);
            var (loadedProvider, setLoadedProvider) = UseState<AliasProvider?>(null);
            var (trustEndpoint, confirmTrust) = UseState<string?>(null);
            var aliasServerInput = this.UseElementRef<TextBox>();
            var aliasDomainInput = this.UseElementRef<TextBox>();
            var (value, setValue) = UseState("");
            var (history, showHistory) = UseState(false);
            var (busy, setBusy) = UseState(false);
            var token = this.UseElementRef<PasswordBox>();
            var request = UseRef<CancellationTokenSource?>(null);
            UseEffect(() => () => request.Current?.Cancel(), []);
            var usingAlias = optionsReady && mode == 2 && usernameMode == 3;
            var loadingAlias = usingAlias && loadedProvider != provider;
            UseEffect(() =>
            {
                if (!usingAlias) return () => { };
                var source = new CancellationTokenSource();
                var cancellation = source.Token;
                _ = LoadAliasSettings();
                return () => { source.Cancel(); source.Dispose(); };

                async Task LoadAliasSettings()
                {
                    setSavedAlias(null);
                    setAliasServer("");
                    setAliasDomain(provider == AliasProvider.ForwardEmail ? "hideaddress.net" : "");
                    if (token.Current is { } input) input.Password = "";
                    try
                    {
                        if (Props.Session is { IsUnlocked: true } session && Props.AliasSettings is { } settings
                            && await settings.LoadAsync(session, provider, cancellation) is { } stored
                            && !cancellation.IsCancellationRequested)
                        {
                            setSavedAlias(new(provider, stored.Server, stored.Trusted));
                            setAliasDomain(stored.Domain);
                            setAliasServer(stored.Server == EmailAliasClient.NormalizeServer(provider, null) ? "" : stored.Server);
                        }
                    }
                    catch (Exception error) when (error is CryptographicException or JsonException or FormatException
                        or IOException or UnauthorizedAccessException or BitwardenException or OperationCanceledException)
                    {
                        if (!cancellation.IsCancellationRequested && Props.Session?.IsUnlocked == true)
                            Props.Notify(t.Choose("无法读取已保存的别名设置。", "Could not read saved alias settings."), InfoBarSeverity.Error);
                    }
                    finally { if (!cancellation.IsCancellationRequested) setLoadedProvider(provider); }
                }
            }, usingAlias, provider, Props.Session);

            var localAddress = mode == 2 && usernameMode is 1 or 2;
            var websiteLabel = usernamePicker ? EmailAddressGenerator.WebsiteLabel(Props.Website) : null;
            var address = new AddressRecipe(usernameMode == 1, usernameMode == 1 ? email : domain,
                (usernameMode == 1 ? options.PlusWebsite : options.CatchAllWebsite) ? websiteLabel : null);
            object recipe = mode switch
            {
                0 => (mode, options.PasswordLength, options.Uppercase, options.Lowercase, options.Digits, options.Symbols,
                    options.MinimumDigits, options.MinimumSymbols, options.AvoidSimilar),
                1 => (mode, options.WordCount, options.Separator, options.CapitalizeWords, options.IncludePhraseNumber),
                2 when localAddress => (mode, address),
                _ => (mode, usernameMode, options.CapitalizeUsername, options.IncludeUsernameNumber, provider),
            };
            UseEffect(() =>
            {
                if (!optionsReady) return () => { };
                if (!localAddress)
                {
                    generatedFor.Current = null;
                    if (usingAlias) setValue("");
                    else Generate();
                    return () => { };
                }
                if (generatedFor.Current == address) return () => { };
                var source = new CancellationTokenSource();
                pendingAddress.Current = source;
                _ = PreviewAddressAsync(source.Token);
                return () =>
                {
                    source.Cancel();
                    source.Dispose();
                    if (ReferenceEquals(pendingAddress.Current, source)) pendingAddress.Current = null;
                };
            }, recipe, optionsReady);

            async Task PreviewAddressAsync(CancellationToken cancellation)
            {
                try
                {
                    await Task.Delay(180, cancellation);
                    if (!cancellation.IsCancellationRequested) GenerateAddress(address, reportErrors: false);
                }
                catch (OperationCanceledException) when (cancellation.IsCancellationRequested) { }
            }

            void GenerateAddress(AddressRecipe draft, bool reportErrors)
            {
                var generated = draft.PlusAddress ? EmailAddressGenerator.PlusAddress(draft.Target, draft.Website)
                    : EmailAddressGenerator.CatchAll(draft.Target, draft.Website);
                generatedFor.Current = draft;
                if (generated is not null) Store(generated);
                else
                {
                    setValue("");
                    if (reportErrors)
                        Props.Notify(t.Choose("无法生成有效地址，请检查邮箱、域名和地址长度。",
                            "Could not generate a valid address. Check the email, domain, and address length."), InfoBarSeverity.Error);
                }
            }

            AddressRecipe CurrentAddress() => address with
            {
                Target = (address.PlusAddress ? emailInput.Current : domainInput.Current)?.Text ?? address.Target,
            };
            var shownValue = localAddress && generatedFor.Current != address ? "" : value;
            string ValueForUse() => localAddress && generatedFor.Current != CurrentAddress() ? "" : shownValue;

            void Store(string generated)
            {
                Props.History.Add(generated);
                setValue(generated);
            }

            void Generate()
            {
                if (request.Current is not null || loadingAlias) return;
                try
                {
                    switch (mode)
                    {
                        case 0:
                            Store(RandomPassword(options.PasswordLength, options.Uppercase, options.Lowercase, options.Digits,
                                options.Symbols, options.MinimumDigits, options.MinimumSymbols, options.AvoidSimilar));
                            break;
                        case 1:
                            var words = Enumerable.Range(0, options.WordCount).Select(_ => FormatWord(RandomWord(), options.CapitalizeWords)).ToArray();
                            if (options.IncludePhraseNumber) words[RandomNumberGenerator.GetInt32(words.Length)] += RandomNumberGenerator.GetInt32(10);
                            Store(string.Join(separatorInput.Current?.Text ?? options.Separator, words));
                            break;
                        case 2 when usernameMode == 0:
                            var word = FormatWord(RandomWord(), options.CapitalizeUsername);
                            Store(options.IncludeUsernameNumber ? word + RandomNumberGenerator.GetInt32(10000).ToString("D4") : word);
                            break;
                        case 2 when localAddress:
                            pendingAddress.Current?.Cancel();
                            var draft = CurrentAddress();
                            if (draft.PlusAddress) SetEmail(draft.Target);
                            else SetDomain(draft.Target);
                            GenerateAddress(draft, reportErrors: true);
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

            async Task CreateAlias(string? approvedServer = null)
            {
                if (request.Current is not null || loadingAlias) return;
                using var source = new CancellationTokenSource();
                request.Current = source;
                var cancellation = source.Token;
                try
                {
                    var customServer = aliasServerInput.Current?.Text ?? aliasServer;
                    var enteredDomain = aliasDomainInput.Current?.Text ?? aliasDomain;
                    setAliasServer(customServer);
                    setAliasDomain(enteredDomain);
                    var endpoint = EmailAliasClient.NormalizeServer(provider, customServer);
                    var targetDomain = EmailAliasClient.RequiresDomain(provider) ? EmailAliasClient.NormalizeDomain(enteredDomain) : "";
                    var apiKey = token.Current?.Password.Trim();
                    var matchesSaved = savedAlias is { } saved && saved.Provider == provider && saved.Endpoint == endpoint;
                    if (string.IsNullOrEmpty(apiKey) && !matchesSaved)
                        throw new EmailAliasException(AliasProblem.InvalidKey);
                    var trusted = approvedServer == endpoint || (matchesSaved && savedAlias!.Trusted);
                    if (EmailAliasClient.RequiresTrust(endpoint) && !trusted)
                    {
                        confirmTrust(endpoint);
                        return;
                    }

                    setBusy(true);
                    var settings = Props.AliasSettings;
                    var remembered = matchesSaved && session?.IsUnlocked == true && settings is not null
                        ? await settings.LoadAsync(session, provider, cancellation) : null;
                    if (string.IsNullOrEmpty(apiKey))
                    {
                        if (remembered is null || remembered.Server != endpoint) throw new EmailAliasException(AliasProblem.InvalidKey);
                        apiKey = remembered.ApiKey;
                    }

                    var created = await Aliases.CreateAsync(provider, apiKey, targetDomain, customServer, trusted ? endpoint : null,
                        cancellation, Props.Website);
                    if (cancellation.IsCancellationRequested || session?.IsUnlocked == false) return;
                    Store(created);
                    if (session is not { IsUnlocked: true } || settings is null) return;
                    if (remembered is null || remembered.Domain != targetDomain || remembered.ApiKey != apiKey || remembered.Trusted != trusted)
                    {
                        try { await settings.SaveAsync(session, provider, new(endpoint, targetDomain, apiKey, trusted), cancellation); }
                        catch (Exception error) when (error is IOException or UnauthorizedAccessException or CryptographicException or BitwardenException)
                        {
                            if (!cancellation.IsCancellationRequested && session.IsUnlocked)
                                Props.Notify(t.Choose("已生成别名，但无法保存提供商设置。", "Alias created. Provider settings could not be saved."), InfoBarSeverity.Warning);
                            return;
                        }
                    }
                    if (cancellation.IsCancellationRequested || !session.IsUnlocked) return;
                    setSavedAlias(new(provider, endpoint, trusted));
                    if (token.Current is { } box) box.Password = "";
                }
                catch (EmailAliasException error)
                {
                    if (!cancellation.IsCancellationRequested) Props.Notify(AliasError(error.Problem), InfoBarSeverity.Error);
                }
                catch (Exception error) when (error is IOException or UnauthorizedAccessException or CryptographicException or JsonException
                    or FormatException or BitwardenException or OperationCanceledException)
                {
                    if (!cancellation.IsCancellationRequested && session?.IsUnlocked != false)
                        Props.Notify(t.Choose("无法使用已保存的别名设置。", "Could not use the saved alias settings."), InfoBarSeverity.Error);
                }
                finally
                {
                    request.Current = null;
                    if (!cancellation.IsCancellationRequested) setBusy(false);
                }
            }

            async Task ForgetAlias()
            {
                if (request.Current is not null || Props.Session is not { IsUnlocked: true } session || Props.AliasSettings is not { } settings) return;
                using var source = new CancellationTokenSource();
                request.Current = source;
                setBusy(true);
                try
                {
                    await settings.DeleteAsync(session, provider, source.Token);
                    if (source.IsCancellationRequested) return;
                    setSavedAlias(null);
                    if (token.Current is { } box) box.Password = "";
                }
                catch (Exception error) when (error is IOException or UnauthorizedAccessException or OperationCanceledException)
                {
                    if (!source.IsCancellationRequested)
                        Props.Notify(t.Choose("无法移除已保存的别名设置。", "Could not remove saved alias settings."), InfoBarSeverity.Error);
                }
                finally
                {
                    request.Current = null;
                    if (!source.IsCancellationRequested) setBusy(false);
                }
            }

            string AliasError(AliasProblem problem) => problem switch
            {
                AliasProblem.InvalidKey => t.Choose("请输入有效的 API 密钥。", "Enter a valid API key."),
                AliasProblem.InvalidDomain => t.Choose("请输入有效的邮箱域名。", "Enter a valid email domain."),
                AliasProblem.InvalidServer => t.Choose("请输入有效的自托管服务器 URL。", "Enter a valid self-hosted server URL."),
                AliasProblem.Denied => t.Choose("提供商拒绝创建别名，请检查 API 权限或订阅。", "The provider denied the request. Check API permissions or your subscription."),
                AliasProblem.RateLimited => t.Choose("请求过多，请稍后重试。", "Too many requests. Try again later."),
                AliasProblem.InvalidResponse => t.Choose("提供商未返回有效的邮箱别名。", "The provider did not return a valid email alias."),
                _ => t.Choose("无法联系别名提供商，请检查连接。", "Could not reach the alias provider. Check your connection."),
            };

            bool SavedAliasMatchesServer()
            {
                try { return savedAlias?.Endpoint == EmailAliasClient.NormalizeServer(provider, aliasServer); }
                catch (EmailAliasException) { return false; }
            }

            if (!optionsReady) return picker ? Border(null) : CenteredPage(BusyRing());

            var types = new[] { t.Choose("密码", "Password"), t.Choose("密码短语", "Passphrase"), t.Choose("用户名", "Username") };
            if (picker) types = types[..2];
            GridSize[] columns = picker ? [GridSize.Star(), GridSize.Star()] : [GridSize.Star(), GridSize.Star(), GridSize.Star()];
            var tabs = Grid(columns: columns, rows: [GridSize.Auto],
                types.Select((name, index) =>
                {
                    var active = mode == index;
                    return Button(name, () => SelectTab(index)).AutomationName(name).CornerRadius(Radius).SubtleButton()
                        .Background(Theme.Ref(active ? "SubtleFillColorSecondaryBrush" : "SubtleFillColorTransparentBrush"))
                        .WithBorder(Theme.Ref(active ? "AccentFillColorDefaultBrush" : "CardStrokeColorDefaultBrush"))
                        .HAlign(HorizontalAlignment.Stretch).IsEnabled(!busy).Grid(row: 0, column: index).WithKey(index.ToString());
                }).ToArray()) with { ColumnSpacing = 4 };
            var result = Surface(Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto, GridSize.Auto],
                TextBox(shownValue).Set(control =>
                {
                    control.IsReadOnly = true;
                    control.TextWrapping = TextWrapping.Wrap;
                    control.FontFamily = new FontFamily("Cascadia Mono, Consolas");
                }).CornerRadius(Radius).AutomationName(t.Choose("生成结果", "Generated value")).Grid(row: 0, column: 0),
                HStack(8, busy || loadingAlias ? BusyRing() : ActionGlyph(usingAlias
                        ? t.Choose("生成别名", "Generate alias") : t.Choose("重新生成", "Regenerate"), "\uE895", Generate),
                        ActionGlyph(t.Choose("复制", "Copy"), "\uE8C8", () =>
                        {
                            if (ValueForUse() is { Length: > 0 } generated) Props.Copy(generated);
                        }).IsEnabled(shownValue.Length > 0))
                    .Margin(12, 0, 0, 0).VAlign(VerticalAlignment.Center).Grid(row: 0, column: 1),
                shownValue.Length == 0 ? null : Caption(t.Choose($"长度 · {shownValue.Length}", $"Length · {shownValue.Length}"))
                    .Margin(0, 5, 0, 0).Grid(row: 1, column: 0)));

            Element? AddressSource(int selected, Action<int> change) => websiteLabel is null ? null
                : ComboBox([t.Choose("随机", "Random"), t.Choose("网站名称", "Website name")], selected,
                    next => { if (next is 0 or 1) change(next); }).Header(t.Choose("地址标识", "Address identifier"))
                    .CornerRadius(Radius);

            Element GeneratorTextField(string label, string target, Action<string> change, ElementRef<TextBox> input, string key,
                int maxLength = 254) =>
                TextBox(default, change, header: label).Ref(input).CornerRadius(Radius)
                    .Set(control => { control.MaxLength = maxLength; EnterToSubmit.Bind(control, Generate); })
                    .OnMountAdd(element => ((TextBox)element).Text = target)
                    .WithKey(key);

            Element controls = mode switch
            {
                0 => VStack(12, Number(t.Choose("长度", "Length"), options.PasswordLength, 5, 128,
                        next => UpdateOptions(current => current with { PasswordLength = next })),
                    Description(t.Choose("使用至少 14 个字符可生成更强的密码。", "Use at least 14 characters for a stronger password.")),
                    CheckBox(options.Uppercase, next => UpdateOptions(current => current with { Uppercase = next }), t.Choose("大写字母 A–Z", "Uppercase A–Z")),
                    CheckBox(options.Lowercase, next => UpdateOptions(current => current with { Lowercase = next }), t.Choose("小写字母 a–z", "Lowercase a–z")),
                    CheckBox(options.Digits, next => UpdateOptions(current => current with { Digits = next }), t.Choose("数字 0–9", "Numbers 0–9")),
                    CheckBox(options.Symbols, next => UpdateOptions(current => current with { Symbols = next }), t.Choose("符号 !@#$…", "Symbols !@#$…")),
                    HStack(10, Number(t.Choose("最少数字", "Minimum digits"), options.MinimumDigits, 0, options.PasswordLength,
                            next => UpdateOptions(current => current with { MinimumDigits = next })).IsEnabled(options.Digits),
                        Number(t.Choose("最少符号", "Minimum symbols"), options.MinimumSymbols, 0, options.PasswordLength,
                            next => UpdateOptions(current => current with { MinimumSymbols = next })).IsEnabled(options.Symbols)),
                    CheckBox(options.AvoidSimilar, next => UpdateOptions(current => current with { AvoidSimilar = next }),
                        t.Choose("避免易混淆的字符", "Avoid ambiguous characters"))),
                1 => VStack(12, Number(t.Choose("单词个数", "Number of words"), options.WordCount, 3, 20,
                        next => UpdateOptions(current => current with { WordCount = next })),
                    GeneratorTextField(t.Choose("单词分隔符", "Word separator"), options.Separator,
                        next => UpdateOptions(current => current with { Separator = next }), separatorInput, "phrase-separator", 4),
                    CheckBox(options.CapitalizeWords, next => UpdateOptions(current => current with { CapitalizeWords = next }),
                        t.Choose("首字母大写", "Capitalize words")),
                    CheckBox(options.IncludePhraseNumber, next => UpdateOptions(current => current with { IncludePhraseNumber = next }),
                        t.Choose("包含数字", "Include number"))),
                _ => VStack(12,
                    ComboBox([t.Choose("随机单词", "Random word"), t.Choose("附加地址电子邮箱", "Plus addressed email"),
                            t.Choose("Catch-all 电子邮箱", "Catch-all email"), t.Choose("转发电子邮件别名", "Forwarded email alias")],
                        usernameMode, next =>
                        {
                            if (next is < 0 or > 3 || next == usernameMode) return;
                            setLoadedProvider(null);
                            confirmTrust(null);
                            UpdateOptions(current => current with { UsernameType = next });
                        })
                        .Header(t.Choose("用户名类型", "Username type")).CornerRadius(Radius).IsEnabled(!busy),
                    usernameMode switch
                    {
                        0 => VStack(10, CheckBox(options.CapitalizeUsername,
                                next => UpdateOptions(current => current with { CapitalizeUsername = next }), t.Choose("首字母大写", "Capitalize word")),
                            CheckBox(options.IncludeUsernameNumber,
                                next => UpdateOptions(current => current with { IncludeUsernameNumber = next }), t.Choose("包含数字", "Include number"))),
                        1 => VStack(10, AddressSource(options.PlusWebsite ? 1 : 0,
                                next => UpdateOptions(current => current with { PlusWebsite = next == 1 })),
                            GeneratorTextField(t.Choose("电子邮箱", "Email address"), email, SetEmail, emailInput, "plus-address-target")),
                        2 => VStack(10, AddressSource(options.CatchAllWebsite ? 1 : 0,
                                next => UpdateOptions(current => current with { CatchAllWebsite = next == 1 })),
                            GeneratorTextField(t.Choose("域名", "Domain"), domain, SetDomain, domainInput, "catch-all-target")),
                        _ => VStack(10,
                            ComboBox(AliasProviderNames, (int)provider, next =>
                            {
                                if (next < 0 || next >= AliasProviderNames.Length || next == (int)provider) return;
                                if (token.Current is { } box) box.Password = "";
                                setLoadedProvider(null);
                                confirmTrust(null);
                                UpdateOptions(current => current with { AliasProvider = (AliasProvider)next });
                            }).Header(t.Choose("服务提供商", "Provider")).CornerRadius(Radius).IsEnabled(!busy),
                            EmailAliasClient.RequiresDomain(provider) ? TextBox(aliasDomain, setAliasDomain,
                                    header: t.Choose("邮箱域名", "Email domain")).Ref(aliasDomainInput).CornerRadius(Radius)
                                .IsEnabled(!busy && !loadingAlias)
                                .Set(control => { control.MaxLength = 253; EnterToSubmit.Bind(control, Generate); }) : null,
                            EmailAliasClient.SupportsCustomServer(provider) ? TextBox(aliasServer, setAliasServer,
                                    header: t.Choose("自托管服务器 URL（可选）", "Self-hosted server URL (optional)"))
                                .Ref(aliasServerInput).CornerRadius(Radius).IsEnabled(!busy && !loadingAlias)
                                .Set(control => { control.MaxLength = 1024; EnterToSubmit.Bind(control, Generate); }) : null,
                            PasswordBox().Header(t.Choose("API 密钥", "API key")).Ref(token).MaxLength(2048)
                                .CornerRadius(Radius).IsEnabled(!busy && !loadingAlias).WithKey(provider.ToString())
                                .Set(control => EnterToSubmit.Bind(control, Generate)),
                            savedAlias?.Provider == provider ? HStack(8,
                                Description(SavedAliasMatchesServer()
                                    ? t.Choose("已保存密钥，留空可继续使用。", "A key is saved. Leave blank to reuse it.")
                                    : t.Choose("已保存的密钥仅用于原服务器。", "The saved key applies to the original server.")),
                                Button(t.Choose("移除", "Remove"), () => _ = ForgetAlias())
                                    .AutomationName(t.Choose("移除保存的密钥", "Remove saved key"))
                                    .CornerRadius(Radius).IsEnabled(!busy && !loadingAlias)) : null,
                            trustEndpoint is null ? null : Surface(VStack(8,
                                BodyStrong(t.Choose("信任自托管服务器", "Trust self-hosted server")),
                                Body(trustEndpoint).TextWrapping(),
                                Description(t.Choose("此地址使用 HTTP 或指向本地网络。确认后将向此地址发送 API 密钥。",
                                    "This address uses HTTP or points to a local network. Confirm to send the API key to this address.")),
                                HStack(8, Button(t.Choose("信任并生成", "Trust and generate"), () =>
                                    {
                                        confirmTrust(null);
                                        _ = CreateAlias(trustEndpoint);
                                    }).AutomationName(t.Choose("信任并生成", "Trust and generate")).AccentButton().CornerRadius(Radius),
                                    Button(t.Choose("取消", "Cancel"), () => confirmTrust(null))
                                        .AutomationName(t.Choose("取消信任此服务器", "Cancel server trust")).CornerRadius(Radius))))),
                    }),
            };

            var optionsCard = Surface(controls).WithKey("generator-options:" + mode);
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
                var content = ScrollView(VStack(14, usernamePicker ? null : tabs, result, Subtitle(t.Choose("选项", "Options")), optionsCard))
                    .MaxHeight(420);
                var useLabel = !usernamePicker ? t.Choose("使用此密码", "Use this password")
                    : usernameMode == 0 ? t.Choose("使用此用户名", "Use this username") : t.Choose("使用此邮箱", "Use this email");
                return (ContentDialog(usernamePicker ? t.Choose("用户名生成器", "Username generator") : t.Choose("密码生成器", "Password generator"),
                    content, useLabel).Closed(result =>
                    {
                        if (result == ContentDialogResult.Primary && ValueForUse() is { Length: > 0 } generated)
                            (Props.UseUsername ?? Props.UsePassword)?.Invoke(generated);
                        Props.Close?.Invoke();
                    }) with
                    {
                        IsOpen = true,
                        IsPrimaryButtonEnabled = shownValue.Length > 0 && !busy,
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
                Subtitle(t.Choose("选项", "Options")), optionsCard,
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
