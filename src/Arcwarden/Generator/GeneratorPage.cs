using System.Security.Cryptography;
using System.Text.Json;
using Arcwarden.Core;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Reactor.Hooks;
using Microsoft.UI.Reactor.Hosting;
using Microsoft.UI.Reactor.Input;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Documents;
using Microsoft.UI.Xaml.Markup;
using Microsoft.UI.Xaml.Media;
using Windows.UI;
using static Arcwarden.UiStyle;
using static Microsoft.UI.Reactor.Factories;

namespace Arcwarden;

internal sealed partial class VaultWindow
{
    private sealed record GeneratorProps(UiText Text, Action<string> Copy, Action<string, InfoBarSeverity> Notify,
        GeneratorHistory? History, ElementTheme Theme, VaultSession Session, Func<bool> IsCurrentUnlockedView,
        PasswordGeneratorPolicy Policy,
        Action<string>? UsePassword = null, Action? Close = null, AliasSettingsStore? AliasSettings = null,
        Action<string>? UseUsername = null, Uri? Website = null,
        GeneratorOptionsStore? OptionsStore = null, PageScrollPosition? ScrollPosition = null, int MinimumValueLength = 1);

    private static readonly Lazy<string[]> EffWords = new(() => File.ReadLines(Program.AssetPath("EffWords.txt"))
        .Where(line => line.Length > 0 && !line.StartsWith('#')).ToArray());

    private sealed class GeneratorPage : Component<GeneratorProps>
    {
        private static readonly EmailAliasClient Aliases = new();
        private static readonly string[] AliasProviderNames = ["SimpleLogin", "Addy.io", "Firefox Relay", "Fastmail", "Forward Email", "DuckDuckGo"];
        private sealed record AliasSettingsSummary(AliasProvider Provider, string Endpoint, bool Trusted);
        private sealed record CredentialPreview(object Recipe, string Value);
        private readonly record struct AddressRecipe(bool PlusAddress, string Target, string? Website);

        public override Element Render()
        {
            var t = Props.Text;
            var usernamePicker = Props.UseUsername is not null;
            var picker = Props.UsePassword is not null || usernamePicker;
            var session = Props.Session;
            var optionsStore = Props.OptionsStore;
            var (preferredOptions, setOptions) = UseState(GeneratorOptions.Default);
            var latestOptions = UseRef(preferredOptions);
            var policy = Props.Policy;
            var options = policy.Apply(preferredOptions);
            options = options with { PasswordLength = Math.Max(options.PasswordLength, Props.MinimumValueLength) };
            var (optionsReady, setOptionsReady) = UseState(optionsStore is null);
            var previousTabMode = UseRef<int?>(null);
            var tabSlideDirection = UseRef(0);
            var tabSlideVersion = UseRef(0);
            var lastAnimatedVersion = UseRef(0);
            var alive = UseRef(true);
            UseEffect(() => () => { alive.Current = false; }, []);
            var isCurrentUnlockedView = Props.IsCurrentUnlockedView;
            bool CanUseGenerator() => alive.Current && isCurrentUnlockedView();
            UseEffect(() =>
            {
                if (!CanUseGenerator() || optionsStore is null) return () => { };
                var source = new CancellationTokenSource();
                var cancellation = source.Token;
                _ = LoadOptionsAsync();
                return () => { source.Cancel(); source.Dispose(); };

                async Task LoadOptionsAsync()
                {
                    try
                    {
                        if (await optionsStore.LoadAsync(session, cancellation) is { } saved && !cancellation.IsCancellationRequested && CanUseGenerator())
                        {
                            latestOptions.Current = saved;
                            setOptions(saved);
                        }
                    }
                    catch (Exception error) when (error is IOException or UnauthorizedAccessException or CryptographicException
                        or FormatException or JsonException or BitwardenException or OperationCanceledException)
                    {
                        if (!cancellation.IsCancellationRequested && CanUseGenerator())
                            Props.Notify(t.Get("Generator.CouldNotReadSavedGeneratorOptions"), InfoBarSeverity.Warning);
                    }
                    finally { if (!cancellation.IsCancellationRequested && CanUseGenerator()) setOptionsReady(true); }
                }
            }, session, optionsStore);

            void UpdateOptions(Func<GeneratorOptions, GeneratorOptions> change)
            {
                if (!CanUseGenerator()) return;
                var next = change(latestOptions.Current).Normalize();
                if (next == latestOptions.Current) return;
                latestOptions.Current = next;
                setOptions(next);
                if (optionsStore is not null) _ = SaveOptionsAsync(next);
            }

            async Task SaveOptionsAsync(GeneratorOptions next)
            {
                try { await optionsStore!.SaveAsync(session, next); }
                catch (Exception error) when (error is IOException or UnauthorizedAccessException or CryptographicException or BitwardenException)
                {
                    if (CanUseGenerator() && latestOptions.Current == next)
                        Props.Notify(t.Get("Generator.CouldNotSaveGeneratorOptions"), InfoBarSeverity.Warning);
                }
            }

            var mode = policy.ModeFor(usernamePicker ? 2 : picker ? options.PasswordTab : options.StandaloneTab);
            var canGenerate = policy.SupportsMode(mode) && (mode != 0 || options.PasswordLength <= GeneratorOptions.MaximumPasswordLength);
            var usernameMode = options.UsernameType;
            var provider = options.AliasProvider;
            var accountEmail = session.CacheAccount.Email;
            var accountDomain = accountEmail[(accountEmail.LastIndexOf('@') + 1)..];
            var email = options.PlusEmail ?? accountEmail;
            var domain = options.CatchAllDomain ?? accountDomain;

            void SelectTab(int index)
            {
                if (session.GeneratorPolicy.ModeFor(index) != index) return;
                UpdateOptions(current => index == 2 ? current with { StandaloneTab = index }
                    : current with { PasswordTab = index, StandaloneTab = picker && current.StandaloneTab == 2 ? 2 : index });
            }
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
            var (credential, setCredential) = UseState<CredentialPreview?>(null);
            var (history, showHistory) = UseState(false);
            var (historyRevision, refreshHistory) = UseState(0);
            var (busy, setBusy) = UseState(false);
            var token = this.UseElementRef<PasswordBox>();
            var request = UseRef<CancellationTokenSource?>(null);
            UseEffect(() => () => request.Current?.Cancel(), []);
            var usingAlias = optionsReady && mode == 2 && usernameMode == 3;
            var loadingAlias = usingAlias && loadedProvider != provider;
            UseEffect(() =>
            {
                if (!usingAlias || !CanUseGenerator()) return () => { };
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
                        if (Props.AliasSettings is { } settings
                            && await settings.LoadAsync(session, provider, cancellation) is { } stored
                            && !cancellation.IsCancellationRequested && CanUseGenerator())
                        {
                            setSavedAlias(new(provider, stored.Server, stored.Trusted));
                            setAliasDomain(stored.Domain);
                            setAliasServer(stored.Server == EmailAliasClient.NormalizeServer(provider, null) ? "" : stored.Server);
                        }
                    }
                    catch (Exception error) when (error is CryptographicException or JsonException or FormatException
                        or IOException or UnauthorizedAccessException or BitwardenException or OperationCanceledException)
                    {
                        if (!cancellation.IsCancellationRequested && CanUseGenerator())
                            Props.Notify(t.Get("Generator.CouldNotReadSavedAliasSettings"), InfoBarSeverity.Error);
                    }
                    finally { if (!cancellation.IsCancellationRequested && CanUseGenerator()) setLoadedProvider(provider); }
                }
            }, usingAlias, provider, Props.Session);

            var localAddress = mode == 2 && usernameMode is 1 or 2;
            var websiteLabel = usernamePicker ? EmailAddressGenerator.WebsiteLabel(Props.Website) : null;
            var address = new AddressRecipe(usernameMode == 1, usernameMode == 1 ? email : domain,
                (usernameMode == 1 ? options.PlusWebsite : options.CatchAllWebsite) ? websiteLabel : null);
            object recipe = mode switch
            {
                0 => (mode, policy, options.PasswordLength, options.Uppercase, options.Lowercase, options.Digits, options.Symbols,
                    options.MinimumDigits, options.MinimumSymbols, options.AvoidSimilar),
                1 => (mode, policy, options.WordCount, options.Separator, options.CapitalizeWords, options.IncludePhraseNumber),
                2 when localAddress => (mode, address),
                _ => (mode, usernameMode, options.CapitalizeUsername, options.IncludeUsernameNumber, provider),
            };
            UseEffect(() =>
            {
                if (!optionsReady || !CanUseGenerator()) return () => { };
                if (mode == 2) setCredential(null);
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
                if (!CanUseGenerator()) return;
                var generated = draft.PlusAddress ? EmailAddressGenerator.PlusAddress(draft.Target, draft.Website)
                    : EmailAddressGenerator.CatchAll(draft.Target, draft.Website);
                generatedFor.Current = draft;
                if (generated is not null) Store(generated);
                else
                {
                    setValue("");
                    if (reportErrors)
                        Props.Notify(t.Get("Generator.InvalidGeneratedAddress"), InfoBarSeverity.Error);
                }
            }

            AddressRecipe CurrentAddress() => address with
            {
                Target = (address.PlusAddress ? emailInput.Current : domainInput.Current)?.Text ?? address.Target,
            };
            var shownValue = mode < 2
                ? canGenerate && credential is { } preview && Equals(preview.Recipe, recipe) ? preview.Value : ""
                : localAddress && generatedFor.Current != address ? "" : value;
            bool IsCurrentCredential() => mode == 2 || (session.GeneratorPolicy == policy && latestOptions.Current == preferredOptions);
            string ValueForUse() => !CanUseGenerator() || !IsCurrentCredential()
                || localAddress && generatedFor.Current != CurrentAddress() ? "" : shownValue;

            void Store(string generated)
            {
                if (!CanUseGenerator() || !IsCurrentCredential()) return;
                Props.History?.Add(generated);
                if (mode < 2) setCredential(new(recipe, generated));
                else setValue(generated);
            }

            void Generate()
            {
                if (!CanUseGenerator() || !canGenerate || !IsCurrentCredential()
                    || request.Current is not null || loadingAlias) return;
                try
                {
                    switch (mode)
                    {
                        case 0:
                            Store(CredentialGenerator.Password(options));
                            break;
                        case 1:
                            Store(CredentialGenerator.Passphrase(EffWords.Value, options, separatorInput.Current?.Text ?? options.Separator));
                            break;
                        case 2 when usernameMode == 0:
                            var word = CredentialGenerator.RandomWord(EffWords.Value, options.CapitalizeUsername);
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
                    if (mode < 2) setCredential(null);
                    else setValue("");
                    Props.Notify(t.Get("Generator.CheckTheGeneratorOptionsAndAddress"), InfoBarSeverity.Error);
                }
            }

            async Task CreateAlias(string? approvedServer = null)
            {
                if (!CanUseGenerator() || request.Current is not null || loadingAlias) return;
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
                    var remembered = matchesSaved && settings is not null
                        ? await settings.LoadAsync(session, provider, cancellation) : null;
                    if (cancellation.IsCancellationRequested || !CanUseGenerator()) return;
                    if (string.IsNullOrEmpty(apiKey))
                    {
                        if (remembered is null || remembered.Server != endpoint) throw new EmailAliasException(AliasProblem.InvalidKey);
                        apiKey = remembered.ApiKey;
                    }

                    var created = await Aliases.CreateAsync(provider, apiKey, targetDomain, customServer, trusted ? endpoint : null,
                        cancellation, Props.Website);
                    if (cancellation.IsCancellationRequested || !CanUseGenerator()) return;
                    Store(created);
                    if (settings is null) return;
                    if (remembered is null || remembered.Domain != targetDomain || remembered.ApiKey != apiKey || remembered.Trusted != trusted)
                    {
                        try { await settings.SaveAsync(session, provider, new(endpoint, targetDomain, apiKey, trusted), cancellation); }
                        catch (Exception error) when (error is IOException or UnauthorizedAccessException or CryptographicException or BitwardenException)
                        {
                            if (!cancellation.IsCancellationRequested && CanUseGenerator())
                                Props.Notify(t.Get("Generator.AliasProviderSettingsSaveFailed"), InfoBarSeverity.Warning);
                            return;
                        }
                    }
                    if (cancellation.IsCancellationRequested || !CanUseGenerator()) return;
                    setSavedAlias(new(provider, endpoint, trusted));
                    if (token.Current is { } box) box.Password = "";
                }
                catch (EmailAliasException error)
                {
                    if (!cancellation.IsCancellationRequested && CanUseGenerator()) Props.Notify(AliasError(error.Problem), InfoBarSeverity.Error);
                }
                catch (Exception error) when (error is IOException or UnauthorizedAccessException or CryptographicException or JsonException
                    or FormatException or BitwardenException or OperationCanceledException)
                {
                    if (!cancellation.IsCancellationRequested && CanUseGenerator())
                        Props.Notify(t.Get("Generator.CouldNotUseTheSavedAliasSettings"), InfoBarSeverity.Error);
                }
                finally
                {
                    request.Current = null;
                    if (!cancellation.IsCancellationRequested) setBusy(false);
                }
            }

            async Task ForgetAlias()
            {
                if (!CanUseGenerator() || request.Current is not null || Props.AliasSettings is not { } settings) return;
                using var source = new CancellationTokenSource();
                request.Current = source;
                setBusy(true);
                try
                {
                    await settings.DeleteAsync(session, provider, source.Token);
                    if (source.IsCancellationRequested || !CanUseGenerator()) return;
                    setSavedAlias(null);
                    if (token.Current is { } box) box.Password = "";
                }
                catch (Exception error) when (error is IOException or UnauthorizedAccessException or OperationCanceledException)
                {
                    if (!source.IsCancellationRequested && CanUseGenerator())
                        Props.Notify(t.Get("Generator.CouldNotRemoveSavedAliasSettings"), InfoBarSeverity.Error);
                }
                finally
                {
                    request.Current = null;
                    if (!source.IsCancellationRequested) setBusy(false);
                }
            }

            string AliasError(AliasProblem problem) => problem switch
            {
                AliasProblem.InvalidKey => t.Get("Generator.EnterAValidAPIKey"),
                AliasProblem.InvalidDomain => t.Get("Generator.EnterAValidEmailDomain"),
                AliasProblem.InvalidServer => t.Get("Generator.EnterAValidSelfHostedServerURL"),
                AliasProblem.Denied => t.Get("Generator.AliasProviderDenied"),
                AliasProblem.RateLimited => t.Get("Generator.TooManyRequestsTryAgainLater"),
                AliasProblem.InvalidResponse => t.Get("Generator.InvalidProviderAlias"),
                _ => t.Get("Generator.AliasProviderUnreachable"),
            };

            bool SavedAliasMatchesServer()
            {
                try { return savedAlias?.Endpoint == EmailAliasClient.NormalizeServer(provider, aliasServer); }
                catch (EmailAliasException) { return false; }
            }

            if (!optionsReady) return picker ? Border(null) : CenteredPage(BusyRing());

            if (previousTabMode.Current is { } priorMode && priorMode != mode)
            {
                tabSlideDirection.Current = mode > priorMode ? 1 : -1;
                tabSlideVersion.Current++;
            }
            previousTabMode.Current = mode;

            void ApplyTabSlide(FrameworkElement panel)
            {
                if (lastAnimatedVersion.Current != tabSlideVersion.Current)
                {
                    lastAnimatedVersion.Current = tabSlideVersion.Current;
                    PanelMotion.PlayTabSlide(panel, tabSlideDirection.Current);
                }
            }

            var types = new[] { t.Get("Common.Password"), t.Get("Generator.Passphrase"), t.Get("Generator.Username") };
            var tabGlyphs = new[] { AppIcons.Key, AppIcons.DocumentText, AppIcons.Person };
            var modes = Enumerable.Range(0, picker ? 2 : types.Length).Where(index => policy.ModeFor(index) == index).ToArray();
            var selectedTab = Math.Max(0, Array.IndexOf(modes, mode));
            Element? tabs = modes.Length > 1
                ? TabStrip(
                    modes.Select(index => (types[index], tabGlyphs[index])).ToArray(),
                    selectedIndex: selectedTab,
                    onSelected: index => SelectTab(modes[index]),
                    enabled: !busy)
                : null;
            var managed = policy.AffectsMode(mode)
                ? Surface(Grid(columns: [GridSize.Auto, GridSize.Star()], rows: [GridSize.Auto],
                    Glyph(AppIcons.Lock, 16).VAlign(VerticalAlignment.Center).Grid(row: 0, column: 0),
                    Description(t.Get("Generator.ManagedOptions")).TextWrapping()
                        .Margin(10, 0, 0, 0).Grid(row: 0, column: 1)), 12)
                : null;
            var strengthScore = mode < 2 && shownValue.Length > 0
                ? VaultSession.EvaluateMasterPasswordStrength(shownValue, null)
                : (int?)null;
            var strengthColor = strengthScore switch
            {
                <= 1 => "SystemFillColorCriticalBrush",
                2 => "SystemFillColorCautionBrush",
                _ => "SystemFillColorSuccessBrush",
            };
            Element previewField = mode == 0 && shownValue.Length > 0
                ? new XamlHostElement(static () => new ColoredPasswordView(),
                    control => ((ColoredPasswordView)control).Update(shownValue, t.Get("Generator.GeneratedValue")))
                    .WithKey("colored-password")
                : TextBox(shownValue).Set(control =>
                {
                    control.IsReadOnly = true;
                    control.TextWrapping = TextWrapping.Wrap;
                    control.FontFamily = new FontFamily("Cascadia Mono, Consolas");
                }).CornerRadius(Radius).AutomationName(t.Get("Generator.GeneratedValue")).WithKey("plain-value");
            var result = Surface(Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto, GridSize.Auto],
                previewField.Grid(row: 0, column: 0),
                HStack(8, busy || loadingAlias ? BusyRing() : ActionGlyph(usingAlias
                        ? t.Get("Generator.GenerateAlias") : t.Get("Generator.Regenerate"), AppIcons.Sync, Generate)
                        .IsEnabled(canGenerate),
                        ActionGlyph(t.Get("Common.Copy"), AppIcons.Copy, () =>
                        {
                            if (ValueForUse() is { Length: > 0 } generated) Props.Copy(generated);
                        }).IsEnabled(shownValue.Length > 0))
                    .Margin(12, 0, 0, 0).VAlign(VerticalAlignment.Center).Grid(row: 0, column: 1),
                shownValue.Length == 0 ? null : HStack(10,
                    Caption(t.Format("Generator.ResultLength", shownValue.Length)).Foreground(Theme.SecondaryText),
                    strengthScore is { } score ? Caption(t.Format("MasterPassword.StrengthStatus", PasswordStrengthLabel(t, score)))
                        .Foreground(Theme.Ref(strengthColor)) : null)
                    .Margin(0, 6, 0, 0).Grid(row: 1, column: 0)));

            Element? AddressSource(int selected, Action<int> change) => websiteLabel is null ? null
                : ComboBox([t.Get("Generator.Random"), t.Get("Generator.WebsiteName")], selected,
                    next => { if (next is 0 or 1) change(next); }).Header(t.Get("Generator.AddressIdentifier"))
                    .CornerRadius(Radius);

            Element GeneratorTextField(string label, string target, Action<string> change, ElementRef<TextBox> input, string key,
                int maxLength = 254) =>
                TextBox(default, change, header: label).Ref(input).CornerRadius(Radius)
                    .Set(control => { control.MaxLength = maxLength; EnterToSubmit.Bind(control, Generate); })
                    .OnMountAdd(element => ((TextBox)element).Text = target)
                    .WithKey(key);

            var length = Math.Min(options.PasswordLength, GeneratorOptions.MaximumPasswordLength);
            var minimumLength = Math.Min(Math.Max(policy.RequiredLength(options), Props.MinimumValueLength),
                GeneratorOptions.MaximumPasswordLength);
            Element controls = !policy.SupportsMode(mode)
                ? Description(t.Get("Generator.UnsupportedManagedOptions")).TextWrapping()
                : mode switch
            {
                0 => VStack(12, Number(t.Get("Generator.Length"), length, minimumLength, GeneratorOptions.MaximumPasswordLength,
                        next => UpdateOptions(current => current with { PasswordLength = next })),
                    Description(t.Get(canGenerate ? "Generator.RecommendedPasswordLength" : "Generator.CharacterMinimumsExceedLength")),
                    CheckBox(options.Uppercase, next => UpdateOptions(current => current with { Uppercase = next }),
                        t.Get("Generator.UppercaseAZ")).IsEnabled(!policy.RequiresUppercase),
                    CheckBox(options.Lowercase, next => UpdateOptions(current => current with { Lowercase = next }),
                        t.Get("Generator.LowercaseAZ")).IsEnabled(!policy.RequiresLowercase),
                    CheckBox(options.Digits, next => UpdateOptions(current => current with { Digits = next }),
                        t.Get("Generator.Numbers09")).IsEnabled(policy.MinimumDigits == 0),
                    CheckBox(options.Symbols, next => UpdateOptions(current => current with { Symbols = next }),
                        t.Get("Generator.Symbols")).IsEnabled(policy.MinimumSymbols == 0),
                    HStack(10, Number(t.Get("Generator.MinimumDigits"), options.MinimumDigits, policy.MinimumDigits, length,
                            next => UpdateOptions(current => current with
                            {
                                MinimumDigits = next,
                                PasswordLength = Math.Max(current.PasswordLength, next),
                            })).IsEnabled(options.Digits),
                        Number(t.Get("Generator.MinimumSymbols"), options.MinimumSymbols, policy.MinimumSymbols, length,
                            next => UpdateOptions(current => current with
                            {
                                MinimumSymbols = next,
                                PasswordLength = Math.Max(current.PasswordLength, next),
                            })).IsEnabled(options.Symbols)),
                    CheckBox(options.AvoidSimilar, next => UpdateOptions(current => current with { AvoidSimilar = next }),
                        t.Get("Generator.AvoidAmbiguousCharacters"))),
                1 => VStack(12, Number(t.Get("Generator.NumberOfWords"), options.WordCount,
                        Math.Max(GeneratorOptions.MinimumWordCount, policy.MinimumWords), GeneratorOptions.MaximumWordCount,
                        next => UpdateOptions(current => current with { WordCount = next })),
                    GeneratorTextField(t.Get("Generator.WordSeparator"), options.Separator,
                        next => UpdateOptions(current => current with { Separator = next }), separatorInput, "phrase-separator", 4),
                    CheckBox(options.CapitalizeWords, next => UpdateOptions(current => current with { CapitalizeWords = next }),
                        t.Get("Generator.CapitalizeWords")).IsEnabled(!policy.RequiresCapitalization),
                    CheckBox(options.IncludePhraseNumber, next => UpdateOptions(current => current with { IncludePhraseNumber = next }),
                        t.Get("Generator.IncludeNumber")).IsEnabled(!policy.RequiresPhraseNumber)),
                _ => VStack(12,
                    ComboBox([t.Get("Generator.RandomWord"), t.Get("Generator.PlusAddressedEmail"),
                            t.Get("Generator.CatchAllEmail"), t.Get("Generator.ForwardedEmailAlias")],
                        usernameMode, next =>
                        {
                            if (next is < 0 or > 3 || next == usernameMode) return;
                            setLoadedProvider(null);
                            confirmTrust(null);
                            UpdateOptions(current => current with { UsernameType = next });
                        })
                        .Header(t.Get("Generator.UsernameType")).CornerRadius(Radius).IsEnabled(!busy),
                    usernameMode switch
                    {
                        0 => VStack(10, CheckBox(options.CapitalizeUsername,
                                next => UpdateOptions(current => current with { CapitalizeUsername = next }), t.Get("Generator.CapitalizeWord")),
                            CheckBox(options.IncludeUsernameNumber,
                                next => UpdateOptions(current => current with { IncludeUsernameNumber = next }), t.Get("Generator.IncludeNumber"))),
                        1 => VStack(10, AddressSource(options.PlusWebsite ? 1 : 0,
                                next => UpdateOptions(current => current with { PlusWebsite = next == 1 })),
                            GeneratorTextField(t.Get("Generator.PlusAddressMailbox"), email, SetEmail, emailInput, "plus-address-target")),
                        2 => VStack(10, AddressSource(options.CatchAllWebsite ? 1 : 0,
                                next => UpdateOptions(current => current with { CatchAllWebsite = next == 1 })),
                            GeneratorTextField(t.Get("Generator.Domain"), domain, SetDomain, domainInput, "catch-all-target")),
                        _ => VStack(10,
                            ComboBox(AliasProviderNames, (int)provider, next =>
                            {
                                if (next < 0 || next >= AliasProviderNames.Length || next == (int)provider) return;
                                if (token.Current is { } box) box.Password = "";
                                setLoadedProvider(null);
                                confirmTrust(null);
                                UpdateOptions(current => current with { AliasProvider = (AliasProvider)next });
                            }).Header(t.Get("Generator.Provider")).CornerRadius(Radius).IsEnabled(!busy),
                            EmailAliasClient.RequiresDomain(provider) ? TextBox(aliasDomain, setAliasDomain,
                                    header: t.Get("Generator.EmailDomain")).Ref(aliasDomainInput).CornerRadius(Radius)
                                .IsEnabled(!busy && !loadingAlias)
                                .Set(control => { control.MaxLength = 253; EnterToSubmit.Bind(control, Generate); }) : null,
                            EmailAliasClient.SupportsCustomServer(provider) ? TextBox(aliasServer, setAliasServer,
                                    header: t.Get("Generator.SelfHostedServerURLOptional"))
                                .Ref(aliasServerInput).CornerRadius(Radius).IsEnabled(!busy && !loadingAlias)
                                .Set(control => { control.MaxLength = 1024; EnterToSubmit.Bind(control, Generate); }) : null,
                            PasswordBox().Header(t.Get("Generator.APIKey")).Ref(token).MaxLength(2048)
                                .CornerRadius(Radius).IsEnabled(!busy && !loadingAlias).WithKey(provider.ToString())
                                .Set(control => EnterToSubmit.Bind(control, Generate)),
                            savedAlias?.Provider == provider ? HStack(8,
                                Description(SavedAliasMatchesServer()
                                    ? t.Get("Generator.AKeyIsSavedLeaveBlankToReuseIt")
                                    : t.Get("Generator.TheSavedKeyAppliesToTheOriginalServer")),
                                Button(t.Get("Common.Remove"), () => _ = ForgetAlias())
                                    .AutomationName(t.Get("Generator.RemoveSavedKey"))
                                    .CornerRadius(Radius).IsEnabled(!busy && !loadingAlias)) : null,
                            trustEndpoint is null ? null : Surface(VStack(8,
                                BodyStrong(t.Get("Generator.TrustSelfHostedServer")),
                                Body(trustEndpoint).TextWrapping(),
                                Description(t.Get("Generator.ConfirmLocalAliasProvider")),
                                HStack(8, Button(t.Get("Generator.TrustAndGenerate"), () =>
                                    {
                                        confirmTrust(null);
                                        _ = CreateAlias(trustEndpoint);
                                    }).AutomationName(t.Get("Generator.TrustAndGenerate")).AccentButton().CornerRadius(Radius),
                                    Button(t.Get("Common.Cancel"), () => confirmTrust(null))
                                        .AutomationName(t.Get("Generator.CancelServerTrust")).CornerRadius(Radius))))),
                    }),
            };

            var optionsCard = Surface(controls).WithKey("generator-options:" + mode);
            var historyOpen = history && CanUseGenerator();
            var historyRows = historyOpen ? Props.History?.Read() ?? [] : [];
            var historyTitle = t.Get("Generator.GeneratorHistory");
            var clearHistoryLabel = t.Get("Generator.ClearHistory");

            void ClearHistory()
            {
                if (!CanUseGenerator()) return;
                Props.History?.Clear();
                refreshHistory(historyRevision + 1);
            }

            Element HistoryRow(GeneratedValue item)
            {
                var id = item.Id;
                return Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                    VStack(2, Body(item.Value).TextWrapping(), Caption(item.When.ToString("g"))).Grid(row: 0, column: 0),
                    ActionGlyph(t.Get("Common.Copy"), AppIcons.Copy, () =>
                    {
                        if (CanUseGenerator() && Props.History?.ReadValue(id) is { } generated) Props.Copy(generated);
                    }).Grid(row: 0, column: 1))
                    .WithKey(id.ToString());
            }

            var historyContent = VStack(12,
                Description(t.Get("Generator.HistoryLifetimeHint")),
                historyRows.Length == 0 ? EmptyState(AppIcons.History, null, t.Get("Generator.NoHistoryYet")) :
                    ScrollView(VStack(6, historyRows.Select(HistoryRow).ToArray())).MaxHeight(320),
                Button(clearHistoryLabel, ClearHistory).CornerRadius(Radius).IsEnabled(historyRows.Length > 0)
                    .AutomationName(clearHistoryLabel).HAlign(HorizontalAlignment.Left).Margin(0, 8, 0, 0));
            if (picker)
            {
                var longEnough = shownValue.Length >= Props.MinimumValueLength;
                var lengthHint = shownValue.Length > 0 && !longEnough
                    ? Description(t.Format("Generator.GeneratedValueTooShort", Props.MinimumValueLength)).TextWrapping() : null;
                var content = ScrollView(VStack(14, usernamePicker ? null : tabs,
                    VStack(14, managed, result, lengthHint, Subtitle(t.Get("Common.Options")), optionsCard)
                        .Set(ApplyTabSlide))).MaxHeight(420);
                var useLabel = !usernamePicker ? t.Get("Generator.UseThisPassword")
                    : usernameMode == 0 ? t.Get("Generator.UseThisUsername") : t.Get("Generator.UseThisEmail");
                var title = t.Get(usernamePicker ? "Generator.UsernameGenerator" : "Generator.PasswordGenerator");
                return DialogChrome.Create(t, title, content, Props.Theme, useLabel, dialog =>
                    {
                        dialog.MinWidth = 420;
                        if (Application.Current.Resources.TryGetValue("AccentButtonStyle", out var accent) && accent is Style style)
                            dialog.PrimaryButtonStyle = style;
                    }, canShow: CanUseGenerator).Closed(result =>
                    {
                        var generated = ValueForUse();
                        if (result == ContentDialogResult.Primary && generated.Length >= Props.MinimumValueLength)
                            (Props.UseUsername ?? Props.UsePassword)?.Invoke(generated);
                        Props.Close?.Invoke();
                    }).IsPrimaryButtonEnabled(longEnough && !busy);
            }

            return ToolPage(VStack(16, Title(t.Get("Generator.Generator")), tabs,
                VStack(16, managed, result, Subtitle(t.Get("Common.Options")), optionsCard).Set(ApplyTabSlide),
                Button(Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                        HStack(7, Glyph(AppIcons.History), ActionLabel(historyTitle)).Grid(row: 0, column: 0),
                        Glyph(AppIcons.ChevronRight, 12).Grid(row: 0, column: 1)), () => { if (CanUseGenerator()) showHistory(true); })
                    .SubtleButton().CornerRadius(Radius).AutomationName(historyTitle).Padding(20)
                    .HAlign(HorizontalAlignment.Stretch).HorizontalContentAlignment(HorizontalAlignment.Stretch)
                    .Background(Theme.Ref("CardBackgroundFillColorDefaultBrush"))
                    .WithBorder(Theme.Ref("CardStrokeColorDefaultBrush")),
                historyOpen ? DialogChrome.Create(t, historyTitle, historyContent, Props.Theme, canShow: CanUseGenerator).Closed(_ =>
                {
                    if (CanUseGenerator()) showHistory(false);
                }) : null)).Set(control => Props.ScrollPosition?.Attach(control));
        }

        private static string PasswordStrengthLabel(UiText t, int score) => score switch
        {
            <= 0 => t.Get("MasterPassword.StrengthVeryWeak"),
            1 => t.Get("MasterPassword.StrengthWeak"),
            2 => t.Get("MasterPassword.StrengthFair"),
            3 => t.Get("MasterPassword.StrengthGood"),
            _ => t.Get("MasterPassword.StrengthStrong"),
        };

        private static NumberBoxElement Number(string label, int value, int min, int max, Action<int> change) =>
            NumberBox(value, next => { if (next >= min && next <= max) change((int)next); }, label)
                .Set(control => { control.Minimum = min; control.Maximum = max; control.SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Inline; })
                .CornerRadius(Radius).AutomationName(label);
    }
}

internal sealed partial class ColoredPasswordView : Grid
{
    private static readonly Lazy<Style> FrameStyle = new(() => (Style)XamlReader.Load("""
        <Style xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" TargetType="Border">
            <Setter Property="Background" Value="{ThemeResource TextControlBackground}" />
            <Setter Property="BorderBrush" Value="{ThemeResource TextControlBorderBrush}" />
        </Style>
        """));
    private static readonly FontFamily MonoFont = new("Cascadia Mono, Consolas");
    private static readonly SolidColorBrush DarkDigitBrush = new(Color.FromArgb(255, 96, 165, 250));
    private static readonly SolidColorBrush DarkSymbolBrush = new(Color.FromArgb(255, 244, 114, 182));
    private static readonly SolidColorBrush LightDigitBrush = new(Color.FromArgb(255, 29, 78, 216));
    private static readonly SolidColorBrush LightSymbolBrush = new(Color.FromArgb(255, 190, 24, 93));

    private readonly RichTextBlock _text = new()
    {
        IsTextSelectionEnabled = true,
        TextWrapping = TextWrapping.Wrap,
        FontFamily = MonoFont,
        FontSize = 15,
        VerticalAlignment = VerticalAlignment.Center,
    };
    private readonly Border _frame = new()
    {
        CornerRadius = new CornerRadius(Radius),
        BorderThickness = new Thickness(1),
        Padding = new Thickness(11, 7, 11, 7),
        MinHeight = 36,
        Style = FrameStyle.Value,
    };
    private string _value = "";
    private ElementTheme _renderedTheme = ElementTheme.Default;

    internal ColoredPasswordView()
    {
        _frame.Child = _text;
        Children.Add(_frame);
        ActualThemeChanged += (_, _) => Render(_value);
    }

    internal void Update(string value, string automationName)
    {
        AutomationProperties.SetName(_text, automationName);
        if (value == _value && _renderedTheme == ActualTheme) return;
        _value = value;
        Render(value);
    }

    private void Render(string value)
    {
        _renderedTheme = ActualTheme;
        var dark = ActualTheme == ElementTheme.Dark;
        var digitBrush = dark ? DarkDigitBrush : LightDigitBrush;
        var symbolBrush = dark ? DarkSymbolBrush : LightSymbolBrush;

        _text.Blocks.Clear();
        var paragraph = new Paragraph();
        var start = 0;
        while (start < value.Length)
        {
            var kind = Classify(value[start]);
            var end = start + 1;
            while (end < value.Length && Classify(value[end]) == kind) end++;
            var run = new Run { Text = value[start..end] };
            if (kind == 1) run.Foreground = digitBrush;
            else if (kind == 2) run.Foreground = symbolBrush;
            paragraph.Inlines.Add(run);
            start = end;
        }
        _text.Blocks.Add(paragraph);
    }

    private static int Classify(char ch) =>
        char.IsAsciiDigit(ch) ? 1 : char.IsLetter(ch) ? 0 : 2;
}
