using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using static Microsoft.UI.Reactor.Factories;

namespace Bytewarden;

internal sealed partial class VaultWindow
{
    private static Element SidebarBoundary() => Border(null).Height(8)
        .Set(control => SidebarScrollFade.Attach(control)).IsHitTestVisible(false).AccessibilityHidden();
}
