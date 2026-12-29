using System.Runtime.CompilerServices;
using Arcwarden.Core;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Reactor.Hooks;
using Microsoft.UI.Reactor.Input;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using static Arcwarden.UiStyle;
using static Microsoft.UI.Reactor.Factories;

namespace Arcwarden;

internal sealed partial class VaultWindow
{
    private sealed record MasterPasswordDialogProps(UiText Text, ElementTheme Theme, string Email,
        MasterPasswordPolicySummary Policy, bool IsOffline,
        Func<bool> Current, Func<string, string, string, CancellationToken, Task<string?>> Submit, Action Close);

    private sealed class MasterPasswordDialog : Component<MasterPasswordDialogProps>
    {
        public override Element Render()
        {
            var props = Props;
            var t = props.Text;
            var currentInput = this.UseElementRef<PasswordBox>();
            var nextInput = this.UseElementRef<PasswordBox>();
            var confirmInput = this.UseElementRef<PasswordBox>();
            var hintInput = this.UseElementRef<TextBox>();
            var (busy, setBusy) = UseState(false);
            var (hintText, setHintText) = UseState("");
            var (message, setMessage) = UseState<string?>(null);
            // Only keep non-secret strength score and exposure status in state; never store plaintext password.
            var (strengthScore, setStrengthScore) = UseState<int?>(null);
            var (exposureStatus, setExposureStatus) = UseState(ExposureStatus.Ready);
            var request = UseRef<CancellationTokenSource?>(null);
            var exposureRequest = UseRef<CancellationTokenSource?>(null);

            UseEffect(() => () =>
            {
                request.Current?.Cancel();
                CancelExposureCheck();
            }, []);

            void CancelExposureCheck()
            {
                if (exposureRequest.Current is not { } pending) return;
                exposureRequest.Current = null;
                pending.Cancel();
                pending.Dispose();
            }

            void OnNewPasswordChanged(PasswordBox box)
            {
                CancelExposureCheck();
                setExposureStatus(ExposureStatus.Ready);
                var value = box.Password;
                setStrengthScore(value.Length == 0 ? null : VaultSession.EvaluateMasterPasswordStrength(value, props.Email));
            }

            async void CheckExposure()
            {
                if (busy || props.IsOffline || !props.Current()) return;
                var candidate = nextInput.Current?.Password ?? "";
                if (candidate.Length == 0) return;

                CancelExposureCheck();
                var dispatcher = DispatcherQueue.GetForCurrentThread();
                var source = new CancellationTokenSource();
                exposureRequest.Current = source;
                setExposureStatus(ExposureStatus.Checking);
                try
                {
                    var exposed = await VaultSession.CheckMasterPasswordExposureAsync(candidate, SharedExposureClient, source.Token)
                        .ConfigureAwait(false);
                    var status = exposed ? ExposureStatus.Exposed : ExposureStatus.NoMatch;
                    dispatcher.TryEnqueue(() =>
                    {
                        if (!source.IsCancellationRequested && ReferenceEquals(exposureRequest.Current, source))
                            setExposureStatus(status);
                    });
                }
                catch (OperationCanceledException) when (source.IsCancellationRequested) { }
                catch (Exception error) when (error is HttpRequestException or IOException or InvalidDataException
                    or OperationCanceledException)
                {
                    dispatcher.TryEnqueue(() =>
                    {
                        if (!source.IsCancellationRequested && ReferenceEquals(exposureRequest.Current, source))
                            setExposureStatus(ExposureStatus.Failed);
                    });
                }
                catch (Exception error)
                {
                    CrashGuard.Record(error, "MasterPasswordDialog.CheckExposure");
                    dispatcher.TryEnqueue(() =>
                    {
                        if (!source.IsCancellationRequested && ReferenceEquals(exposureRequest.Current, source))
                            setExposureStatus(ExposureStatus.Failed);
                    });
                }
                finally
                {
                    candidate = "";
                    if (!dispatcher.TryEnqueue(() =>
                    {
                        if (ReferenceEquals(exposureRequest.Current, source))
                        {
                            exposureRequest.Current = null;
                            source.Dispose();
                        }
                    }))
                    {
                        source.Dispose();
                    }
                }
            }

            async void Submit()
            {
                if (request.Current is not null || !props.Current()) return;
                var current = currentInput.Current?.Password ?? "";
                var next = nextInput.Current?.Password ?? "";
                var hint = hintInput.Current?.Text ?? hintText;
                if (current.Length == 0) { setMessage(t.Get("MasterPassword.EnterCurrent")); return; }
                if (next.Length < props.Policy.EffectiveMinLength)
                {
                    setMessage(t.Format("Accounts.RegistrationPasswordMinimum", props.Policy.EffectiveMinLength));
                    return;
                }
                if (next == current) { setMessage(t.Get("MasterPassword.RequireDifferent")); return; }
                if (next != confirmInput.Current?.Password) { setMessage(t.Get("Accounts.RegistrationPasswordMismatch")); return; }
                if (!props.Policy.IsSatisfiedBy(next, props.Email))
                {
                    setMessage(t.Get("MasterPassword.InvalidReplacement"));
                    return;
                }
                if (!BitwardenClient.IsRegistrationHintSafe(hint, next))
                {
                    setMessage(t.Get("Accounts.RegistrationHintContainsPassword"));
                    return;
                }

                CancelExposureCheck();
                request.Current = new CancellationTokenSource();
                var source = request.Current;
                setBusy(true);
                setMessage(null);
                setStrengthScore(null);
                setExposureStatus(ExposureStatus.Ready);
                ClearInputs();
                try
                {
                    var error = await props.Submit(current, next, hint, source.Token);
                    if (!source.IsCancellationRequested && error is not null) setMessage(t.Get(error));
                }
                catch (Exception error)
                {
                    CrashGuard.Record(error, "MasterPasswordDialog.Submit");
                    if (!source.IsCancellationRequested) setMessage(t.Get("Vault.VaultOperationFailed"));
                }
                finally
                {
                    current = "";
                    next = "";
                    request.Current = null;
                    if (!source.IsCancellationRequested) setBusy(false);
                    source.Dispose();
                }
            }

            void ClearInputs()
            {
                if (currentInput.Current is { } first) first.Password = "";
                if (nextInput.Current is { } second) second.Password = "";
                if (confirmInput.Current is { } third) third.Password = "";
            }

            Element Secret(string key, ElementRef<PasswordBox> field, Action<PasswordBox>? onChanged = null)
            {
                var label = t.Get(key);
                return PasswordBox().Header(label).AutomationName(label).CornerRadius(Radius)
                    .MaxLength(BitwardenClient.RegistrationPasswordMaximum).Ref(field).IsEnabled(!busy)
                    .Set(control =>
                    {
                        EnterToSubmit.Bind(control, Submit);
                        if (onChanged is not null) PasswordChangedBinding.Bind(control, onChanged);
                    });
            }

            string? policyText = null;
            if (props.Policy.HasRules)
            {
                var rules = new List<string>
                {
                    t.Format("MasterPassword.PolicyMinLength", props.Policy.EffectiveMinLength),
                };
                if (props.Policy.MinComplexity > 0)
                    rules.Add(t.Format("MasterPassword.PolicyMinStrength", StrengthLabel(t, props.Policy.MinComplexity)));
                if (props.Policy.RequireUpper) rules.Add(t.Get("MasterPassword.PolicyUpper"));
                if (props.Policy.RequireLower) rules.Add(t.Get("MasterPassword.PolicyLower"));
                if (props.Policy.RequireNumbers) rules.Add(t.Get("MasterPassword.PolicyNumbers"));
                if (props.Policy.RequireSpecial) rules.Add(t.Get("MasterPassword.PolicySpecial"));
                policyText = t.Format("MasterPassword.PolicyRequirements", string.Join(" · ", rules));
            }

            Element? strengthView = null;
            if (strengthScore is { } score)
            {
                var strengthColor = score switch
                {
                    <= 1 => "SystemFillColorCriticalBrush",
                    2 => "SystemFillColorCautionBrush",
                    _ => "SystemFillColorSuccessBrush",
                };
                var exposureMessage = exposureStatus switch
                {
                    ExposureStatus.Checking => t.Get("Vault.CheckingPasswordExposure"),
                    ExposureStatus.Exposed => t.Get("Vault.PasswordExposureFound"),
                    ExposureStatus.NoMatch => t.Get("Vault.NoKnownPasswordExposure"),
                    ExposureStatus.Failed => t.Get("Vault.PasswordExposureFailed"),
                    _ => null,
                };
                var exposureColor = exposureStatus switch
                {
                    ExposureStatus.Exposed => "SystemFillColorCriticalBrush",
                    ExposureStatus.NoMatch => "SystemFillColorSuccessBrush",
                    _ => "TextFillColorSecondaryBrush",
                };

                strengthView = VStack(6,
                    Caption(t.Format("MasterPassword.StrengthStatus", StrengthLabel(t, score)))
                        .Foreground(Theme.Ref(strengthColor)).TextWrapping(),
                    !props.IsOffline && exposureStatus is ExposureStatus.Ready or ExposureStatus.Failed
                        ? Button(t.Get("Vault.CheckPasswordExposure"), CheckExposure)
                            .CornerRadius(Radius).HAlign(HorizontalAlignment.Left).IsEnabled(!busy)
                            .ToolTip(t.Get("Vault.CheckPasswordExposureHint"))
                        : null,
                    exposureMessage is null ? null
                        : HStack(6,
                            exposureStatus == ExposureStatus.Checking ? BusyRing() : null,
                            Caption(exposureMessage).Foreground(Theme.Ref(exposureColor)).TextWrapping()));
            }

            var title = t.Get("MasterPassword.Change");
            var form = VStack(12,
                BodyStrong(props.Email).TextWrapping(),
                Description(t.Get("MasterPassword.SignInAgainHint")).TextWrapping(),
                policyText is null ? null : Surface(Caption(policyText).Foreground(Theme.SecondaryText).TextWrapping(), 10),
                Secret("MasterPassword.Current", currentInput),
                Secret("MasterPassword.New", nextInput, OnNewPasswordChanged),
                strengthView,
                Secret("Accounts.RegistrationConfirmPassword", confirmInput),
                TextBox(hintText, setHintText, header: t.Get("Accounts.RegistrationPasswordHint")).Ref(hintInput).IsEnabled(!busy)
                    .AutomationName(t.Get("Accounts.RegistrationPasswordHint")).CornerRadius(Radius).Set(input =>
                    {
                        input.MaxLength = BitwardenClient.RegistrationHintMaximum;
                        input.IsSpellCheckEnabled = false;
                        EnterToSubmit.Bind(input, Submit);
                    }),
                message is null ? null : Description(message).TextWrapping()
                    .Foreground(Theme.Ref("SystemFillColorCriticalBrush")),
                Button(HStack(8, busy ? BusyRing() : null, Body(title)), Submit).AccentButton()
                    .AutomationName(title).CornerRadius(Radius).HAlign(HorizontalAlignment.Left).IsEnabled(!busy));
            return DialogChrome.Create(t, title, form, props.Theme, canShow: props.Current)
                .Closed(_ =>
                {
                    request.Current?.Cancel();
                    CancelExposureCheck();
                    ClearInputs();
                    props.Close();
                });
        }

        private static string StrengthLabel(UiText t, int score) => score switch
        {
            <= 0 => t.Get("MasterPassword.StrengthVeryWeak"),
            1 => t.Get("MasterPassword.StrengthWeak"),
            2 => t.Get("MasterPassword.StrengthFair"),
            3 => t.Get("MasterPassword.StrengthGood"),
            _ => t.Get("MasterPassword.StrengthStrong"),
        };

        private sealed class PasswordChangedBinding
        {
            private static readonly ConditionalWeakTable<PasswordBox, PasswordChangedBinding> Bindings = new();
            private readonly PasswordBox _box;
            private Action<PasswordBox>? _changed;

            public static void Bind(PasswordBox box, Action<PasswordBox> changed) =>
                Bindings.GetValue(box, static element => new PasswordChangedBinding(element))._changed = changed;

            private PasswordChangedBinding(PasswordBox box)
            {
                _box = box;
                box.PasswordChanged += OnPasswordChanged;
                box.Unloaded += OnUnloaded;
            }

            private void OnPasswordChanged(object sender, RoutedEventArgs args) => _changed?.Invoke(_box);

            private void OnUnloaded(object sender, RoutedEventArgs args)
            {
                _box.PasswordChanged -= OnPasswordChanged;
                _box.Unloaded -= OnUnloaded;
                Bindings.Remove(_box);
                _changed = null;
            }
        }
    }
}
