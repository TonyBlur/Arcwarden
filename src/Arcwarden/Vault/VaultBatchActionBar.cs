using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Reactor.Hooks;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Animation;
using Windows.Foundation;
using Windows.UI.ViewManagement;
using static Arcwarden.UiStyle;
using static Microsoft.UI.Reactor.Factories;

namespace Arcwarden;

internal sealed partial class VaultWindow
{
    private sealed record VaultBatchCommand(string Label, string Glyph, Action Invoke, bool Enabled, bool Destructive = false);
    private sealed record VaultBatchProps(UiText Text, Material Material, int Count, IReadOnlyList<VaultBatchCommand> Commands);

    private sealed class VaultBatchActionBar : Component<VaultBatchProps>
    {
        public override Element Render()
        {
            var barRef = this.UseElementRef<Border>();
            var lastCount = UseRef(0);
            var layout = UseMemo(() => new BatchActionLayout(), []);
            UseEffect(() => layout.Stop, layout);
            var visible = Props.Count > 0;
            if (visible) lastCount.Current = Props.Count;

            UseEffect(() =>
            {
                if (barRef.Current is not { } bar || (!visible && bar.Visibility == Visibility.Collapsed)) return () => { };

                if (visible)
                {
                    bar.Visibility = Visibility.Visible;
                    layout.Update(bar, bar.ActualWidth);
                }
                var animation = PanelMotion.Play(bar, showing: visible, horizontal: false, completed: () =>
                {
                    if (!visible) bar.Visibility = Visibility.Collapsed;
                });
                return () =>
                {
                    animation?.Stop();
                    if (visible) PanelMotion.Reset(bar);
                };
            }, visible);
            UseEffect(() =>
            {
                if (barRef.Current is { } bar) layout.Update(bar, bar.ActualWidth);
            }, Props.Commands.Count, Props.Text.Culture);

            var actions = HStack(BatchButtonGap, Props.Commands.Select(command => BatchButton(command)
                .WithKey("batch-action:" + command.Label)).ToArray()).HAlign(HorizontalAlignment.Right);
            var label = Props.Text.Format("Vault.SelectedCount", lastCount.Current);
            return Border(Grid(columns: [GridSize.Star(), GridSize.Auto], rows: [GridSize.Auto],
                    Body(label).TextTrimming(TextTrimming.CharacterEllipsis).ToolTip(label)
                        .Margin(8, 0, 10, 0).VAlign(VerticalAlignment.Center).Grid(row: 0, column: 0),
                    actions.Grid(row: 0, column: 1)))
                .Ref(barRef).OnMountAdd(bar => bar.Visibility = Visibility.Collapsed)
                .Background(Theme.Ref(Props.Material == Material.Solid
                    ? "SolidBackgroundFillColorBaseBrush" : "AcrylicInAppFillColorDefaultBrush"))
                .Padding(BatchBarHorizontalPadding, BatchBarVerticalPadding)
                .BorderBrush(Theme.Ref("SurfaceStrokeColorFlyoutBrush")).BorderThickness(BatchBarBorderWidth)
                .CornerRadius(Radius).HAlign(HorizontalAlignment.Stretch).VAlign(VerticalAlignment.Bottom)
                .Margin(8, 0, 8, BatchBarBottomInset).IsHitTestVisible(visible)
                .OnSizeChanged((bar, args) => layout.Update((Border)bar, args.NewSize.Width));
        }

        private static ButtonElement BatchButton(VaultBatchCommand command)
        {
            var caption = ActionLabel(command.Label).TextTrimming(TextTrimming.Clip)
                .AccessibilityHidden().VAlign(VerticalAlignment.Center);
            var button = Button(HStack(BatchLabelGap, Glyph(command.Glyph, BatchIconSize), caption), command.Invoke)
                .AutomationName(command.Label).ToolTip(command.Label).HorizontalContentAlignment(HorizontalAlignment.Center)
                .Height(BatchButtonHeight).Padding(BatchIconButtonPadding, 0).CornerRadius(BatchButtonCornerRadius)
                .MinWidth(BatchIconButtonWidth).IsEnabled(command.Enabled);
            return command.Destructive
                ? button.Set(ApplyBatchDeleteStyle).Foreground(Theme.Ref("SystemFillColorCriticalBrush")) : button;
        }
    }

    private const double BatchIconSize = 16;
    private const double BatchIconButtonWidth = ActionGlyphSize;
    private const double BatchButtonHeight = ActionGlyphSize;
    private const double BatchButtonCornerRadius = 4;
    private const double BatchLabelButtonPadding = 11;
    private const double BatchIconButtonPadding = 6;
    private const double BatchButtonGap = 4;
    private const double BatchLabelGap = 6;
    private const double BatchBarHorizontalPadding = 4;
    private const double BatchBarVerticalPadding = 4;
    private const double BatchBarBorderWidth = 1;
    private const double BatchBarHeight = BatchButtonHeight + 2 * (BatchBarVerticalPadding + BatchBarBorderWidth);
    private const double BatchBarBottomInset = 8;
    private sealed class BatchActionLayout
    {
        private const double SelectionLabelWidth = 84;
        private const double ButtonBorderAllowance = 2;
        private static readonly TimeSpan TransitionDuration = TimeSpan.FromMilliseconds(150);
        private double _availableWidth = -1;
        private Storyboard? _transition;
        private readonly Dictionary<(string Text, double FontSize), double> _labelWidthCache = [];

        public void Stop()
        {
            _transition?.Stop();
            _transition = null;
        }

        public void Update(Border bar, double availableWidth)
        {
            if (availableWidth <= 0 || bar.Visibility != Visibility.Visible || bar.Child is not Grid surface
                || surface.Children[1] is not StackPanel actions) return;

            var buttons = actions.Children.Cast<Button>().Select(button =>
            {
                var content = (StackPanel)button.Content;
                var label = (TextBlock)content.Children[1];
                var cacheKey = (label.Text ?? "", label.FontSize);
                if (!_labelWidthCache.TryGetValue(cacheKey, out var labelWidth))
                {
                    var measure = new TextBlock
                    {
                        Text = label.Text, FontFamily = label.FontFamily, FontSize = label.FontSize,
                        FontWeight = label.FontWeight, IsTextScaleFactorEnabled = label.IsTextScaleFactorEnabled,
                    };
                    measure.Measure(new Size(double.PositiveInfinity, double.PositiveInfinity));
                    labelWidth = Math.Ceiling(measure.DesiredSize.Width);
                    if (_labelWidthCache.Count > 32) _labelWidthCache.Clear();
                    _labelWidthCache[cacheKey] = labelWidth;
                }
                var fullWidth = Math.Max(BatchIconButtonWidth, BatchIconSize + labelWidth + BatchLabelGap
                    + 2 * BatchLabelButtonPadding + ButtonBorderAllowance);
                return (Button: button, Content: content, Label: label, LabelWidth: labelWidth, FullWidth: fullWidth);
            }).ToArray();
            var horizontalInsets = 2 * (BatchBarHorizontalPadding + BatchBarBorderWidth);
            var actionGaps = (buttons.Length - 1) * BatchButtonGap;
            var requiredWidth = buttons.Sum(item => item.FullWidth) + actionGaps + horizontalInsets + SelectionLabelWidth;
            var show = availableWidth >= requiredWidth;
            var wasMeasured = _availableWidth > 0;
            _availableWidth = availableWidth;
            if (buttons.All(item => item.Button.GetAnimationBaseValue(FrameworkElement.WidthProperty) is double width
                && width == (show ? item.FullWidth : BatchIconButtonWidth))) return;

            // Compress a width jump into the visible area before animating, keeping the leftmost action reachable.
            var compactWidth = buttons.Length * BatchIconButtonWidth;
            var shownWidth = buttons.Sum(item => double.IsFinite(item.Button.Width) ? item.Button.Width : BatchIconButtonWidth);
            var actionWidth = Math.Max(compactWidth, availableWidth - horizontalInsets - actionGaps - SelectionLabelWidth);
            var fraction = shownWidth <= actionWidth ? 1 : (actionWidth - compactWidth) / (shownWidth - compactWidth);
            var initial = buttons.Select(item => (item.Button.Width, item.Label.Width, item.Label.Opacity, item.Content.Spacing)).ToArray();
            Stop();
            var transition = wasMeasured && SystemMotion.AnimationsEnabled
                ? new Storyboard { FillBehavior = FillBehavior.Stop } : null;
            for (var index = 0; index < buttons.Length; index++)
            {
                var (button, content, label, fullLabelWidth, fullWidth) = buttons[index];
                var (width, labelWidth, opacity, spacing) = initial[index];
                var targetWidth = show ? fullWidth : BatchIconButtonWidth;
                var targetLabelWidth = show ? fullLabelWidth : 0;
                var targetOpacity = show ? 1 : 0;
                var targetSpacing = show ? BatchLabelGap : 0;
                button.Width = targetWidth;
                label.Width = targetLabelWidth;
                label.Opacity = targetOpacity;
                content.Spacing = targetSpacing;
                if (transition is null) continue;
                Add(button, nameof(FrameworkElement.Width), BatchIconButtonWidth + (width - BatchIconButtonWidth) * fraction,
                    targetWidth, dependent: true);
                Add(label, nameof(FrameworkElement.Width), labelWidth * fraction, targetLabelWidth, dependent: true);
                Add(label, nameof(UIElement.Opacity), opacity, targetOpacity, dependent: false);
                Add(content, nameof(StackPanel.Spacing), spacing * fraction, targetSpacing, dependent: true);
            }
            _transition = transition;
            transition?.Begin();

            void Add(DependencyObject target, string property, double from, double to, bool dependent)
            {
                if (!double.IsFinite(from) || Math.Abs(from - to) < 0.1) return;
                var motion = new DoubleAnimation
                {
                    From = from, To = to, Duration = new Duration(TransitionDuration), EnableDependentAnimation = dependent,
                    EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut },
                };
                Storyboard.SetTarget(motion, target);
                Storyboard.SetTargetProperty(motion, property);
                transition!.Children.Add(motion);
            }
        }
    }

    private static void ApplyBatchDeleteStyle(Button button)
    {
        if (button.Resources.ThemeDictionaries.Count != 0) return;
        button.Resources.ThemeDictionaries.Add("Default", BatchDeleteResources(dark: true));
        button.Resources.ThemeDictionaries.Add("Light", BatchDeleteResources(dark: false));
        button.Resources.ThemeDictionaries.Add("HighContrast", new ResourceDictionary());
    }

    private static ResourceDictionary BatchDeleteResources(bool dark)
    {
        var hover = new SolidColorBrush(dark
            ? Windows.UI.Color.FromArgb(255, 255, 153, 164) : Windows.UI.Color.FromArgb(255, 196, 43, 28));
        var pressed = new SolidColorBrush(dark
            ? Windows.UI.Color.FromArgb(255, 231, 123, 137) : Windows.UI.Color.FromArgb(255, 163, 32, 23));
        var onRed = new SolidColorBrush(dark ? Microsoft.UI.Colors.Black : Microsoft.UI.Colors.White);
        return new ResourceDictionary
        {
            ["ButtonBackgroundPointerOver"] = hover,
            ["ButtonBorderBrushPointerOver"] = hover,
            ["ButtonForegroundPointerOver"] = onRed,
            ["ButtonBackgroundPressed"] = pressed,
            ["ButtonBorderBrushPressed"] = pressed,
            ["ButtonForegroundPressed"] = onRed,
        };
    }

    private static string DeleteLabel(UiText t, bool permanent) => permanent
        ? t.Get("Vault.PermanentlyDelete") : t.Get("Common.Delete");

    private static ButtonElement DeleteButton(UiText t, Action delete, bool enabled, bool iconOnly = false, bool permanent = false)
    {
        var label = DeleteLabel(t, permanent);
        return (iconOnly ? ActionGlyph(label, AppIcons.Delete, delete) : IconButton(label, AppIcons.Delete, delete))
            .Foreground(Theme.Ref("SystemFillColorCriticalBrush")).IsEnabled(enabled);
    }

}
