using System.Globalization;
using Bytewarden.Core;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Reactor.Hooks;
using Microsoft.UI.Xaml;
using static Microsoft.UI.Reactor.Factories;

namespace Bytewarden;

internal sealed partial class VaultWindow
{
    private sealed record ItemDateProps(UiText Text, string Label, string Value, Action<string> Change, Action Save, bool Busy);

    private sealed class ItemDateField : Component<ItemDateProps>
    {
        public override Element Render()
        {
            var p = Props;
            var t = p.Text;
            var initial = UseMemo(() => p.Value.Split('-'), []);
            var (year, setYear) = UseState(initial.ElementAtOrDefault(0) ?? "");
            var (month, setMonth) = UseState(int.TryParse(initial.ElementAtOrDefault(1), out var parsed) && parsed is >= 1 and <= 12 ? parsed : 0);
            var (day, setDay) = UseState(initial.ElementAtOrDefault(2) ?? "");
            var months = new[] { t.Choose("选择月份", "Select month") }.Concat(Enumerable.Range(1, 12).Select(index =>
                t.Choose($"{index} 月", CultureInfo.InvariantCulture.DateTimeFormat.GetMonthName(index)))).ToArray();
            void Change(string y, int m, string d)
            {
                setYear(y); setMonth(m); setDay(d);
                p.Change(y.Length == 0 && m == 0 && d.Length == 0 ? "" : $"{y}-{(m == 0 ? "" : m.ToString("00"))}-{d.PadLeft(2, '0')}");
            }
            string Digits(string value) => string.Concat(value.Where(char.IsAsciiDigit));
            var invalid = !VaultSession.IsValidItemDate(p.Value);
            return VStack(6, BodyStrong(p.Label),
                Grid(columns: [GridSize.Star(1.1), GridSize.Star(1.6), GridSize.Star()], rows: [GridSize.Auto],
                    TextBox(year, value => Change(Digits(value), month, day), header: t.Choose("年", "Year"))
                        .MaxLength(4).CornerRadius(Radius).IsEnabled(!p.Busy).AutomationName(p.Label + " · " + t.Choose("年", "Year"))
                        .Set(control => EnterToSubmit.Bind(control, p.Save)).Grid(row: 0, column: 0),
                    ComboBox(months, month, value => { if (value is >= 0 and <= 12) Change(year, value, day); })
                        .Set(control => control.Header = t.Choose("月", "Month")).CornerRadius(Radius).IsEnabled(!p.Busy)
                        .HAlign(HorizontalAlignment.Stretch)
                        .AutomationName(p.Label + " · " + t.Choose("月", "Month")).Grid(row: 0, column: 1),
                    TextBox(day, value => Change(year, month, Digits(value)), header: t.Choose("日", "Day"))
                        .MaxLength(2).CornerRadius(Radius).IsEnabled(!p.Busy).AutomationName(p.Label + " · " + t.Choose("日", "Day"))
                        .Set(control => EnterToSubmit.Bind(control, p.Save)).Grid(row: 0, column: 2)) with { ColumnSpacing = 8 },
                invalid ? Description(t.Choose("请输入完整、有效的日期。", "Enter a complete, valid date."))
                    .Foreground(Theme.Ref("SystemFillColorCriticalBrush")) : null);
        }
    }
}
