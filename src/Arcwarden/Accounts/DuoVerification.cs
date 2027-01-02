using System.Runtime.InteropServices;
using Arcwarden.Core;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.Web.WebView2.Core;
using static Arcwarden.UiStyle;
using static Microsoft.UI.Reactor.Factories;

namespace Arcwarden;

internal static class DuoVerification
{
    private static int _activePrompts;
    private static string CacheDirectory => Path.Combine(AppStorage.DirectoryPath, "DuoWebView");

    private static void ScheduleCacheCleanup()
    {
        _ = Task.Run(async () =>
        {
            await Task.Delay(1500).ConfigureAwait(false);
            if (Volatile.Read(ref _activePrompts) == 0)
                StorageHygiene.TryDeleteTreeWithoutReparsePoints(CacheDirectory);
        });
    }

    internal sealed class Failed(bool unavailable) : Exception
    {
        public bool Unavailable { get; } = unavailable;
    }

    internal sealed class Prompt(DuoTwoStep challenge, TwoFactorMethod method, CancellationToken cancellation)
    {
        private readonly TaskCompletionSource<VerificationCode?> _result = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public Task<VerificationCode?> Result => _result.Task.WaitAsync(cancellation);

        public Element Render(Window window, UiText text, ElementTheme theme)
        {
            var root = window.Content as FrameworkElement;
            var width = Math.Clamp((root?.ActualWidth ?? 680) - 120, 280, 640);
            var height = Math.Clamp((root?.ActualHeight ?? 720) - 215, 200, 500);
            Action? closeBrowser = null;
            var host = XamlHost(() => CreateBrowser(text, width, height, out closeBrowser));
            var content = VStack(12, Body(challenge.AuthorizationUrl.IdnHost).TextWrapping(), host);
            return DialogChrome.Create(text, text.Get("Accounts.DuoVerification"), content, theme,
                configure: dialog => dialog.Resources["ContentDialogMaxWidth"] = width + 72,
                canShow: () => !cancellation.IsCancellationRequested,
                maxWidth: width)
                .Closed(_ =>
                {
                    closeBrowser?.Invoke();
                    _result.TrySetResult(null);
                });
        }

        private FrameworkElement CreateBrowser(UiText text, double width, double height, out Action closeBrowser)
        {
            var loading = new ProgressRing
            {
                IsActive = true, HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center,
            };
            AutomationProperties.SetName(loading, text.Get("Accounts.LoadingDuo"));
            var web = new WebView2 { Visibility = Visibility.Collapsed };
            AutomationProperties.SetName(web, text.Get("Accounts.DuoVerification"));
            var browser = new Grid { Width = width, Height = height };
            browser.Children.Add(web);
            browser.Children.Add(loading);
            var started = false;
            var closed = false;
            var counted = false;
            void Cleanup()
            {
                if (closed) return;
                closed = true;
                try { web.Close(); }
                catch (Exception error) when (error is COMException or InvalidOperationException or ObjectDisposedException) { }
                _result.TrySetResult(null);
                if (counted)
                {
                    counted = false;
                    if (Interlocked.Decrement(ref _activePrompts) == 0)
                        ScheduleCacheCleanup();
                }
            }
            closeBrowser = Cleanup;
            browser.Unloaded += (_, _) => Cleanup();

            void Finish(VerificationCode? response, Failed? error = null)
            {
                if (closed || cancellation.IsCancellationRequested) return;
                if (error is null) _result.TrySetResult(response);
                else _result.TrySetException(error);
            }

            browser.Loaded += async (_, _) =>
            {
                if (started || closed || cancellation.IsCancellationRequested) return;
                started = true;
                counted = true;
                Interlocked.Increment(ref _activePrompts);
                try
                {
                    var environment = await CoreWebView2Environment.CreateWithOptionsAsync(
                        null, CacheDirectory, null);
                    if (closed || cancellation.IsCancellationRequested) return;
                    var options = environment.CreateCoreWebView2ControllerOptions();
                    options.IsInPrivateModeEnabled = true;
                    // Keep the control loaded for initialization, with the progress indicator above it.
                    web.Visibility = Visibility.Visible;
                    await web.EnsureCoreWebView2Async(environment, options);
                    if (closed || cancellation.IsCancellationRequested) return;
                    var core = web.CoreWebView2;
                    core.Settings.AreDevToolsEnabled = false;
                    core.Settings.AreDefaultContextMenusEnabled = false;
                    core.Settings.IsWebMessageEnabled = false;
                    core.NewWindowRequested += (_, args) => args.Handled = true;
                    core.DownloadStarting += (_, args) => args.Cancel = true;
                    core.LaunchingExternalUriScheme += (_, args) => args.Cancel = true;
                    core.PermissionRequested += (_, args) => args.State = CoreWebView2PermissionState.Deny;
                    core.NavigationStarting += (_, args) =>
                    {
                        if (!_result.Task.IsCompleted && !cancellation.IsCancellationRequested && challenge.IsProviderPage(args.Uri)) return;
                        args.Cancel = true;
                        var response = challenge.Complete(args.Uri, method);
                        Finish(response, response is null ? new Failed(false) : null);
                    };
                    core.NavigationCompleted += (_, args) =>
                    {
                        loading.IsActive = false;
                        if (!args.IsSuccess) Finish(null, new Failed(false));
                    };
                    core.ProcessFailed += (_, _) => Finish(null, new Failed(true));
                    core.Navigate(challenge.AuthorizationUrl.AbsoluteUri);
                }
                catch (Exception error) when (error is COMException or InvalidOperationException or
                    DllNotFoundException or IOException or UnauthorizedAccessException or OperationCanceledException)
                {
                    Finish(null, new Failed(true));
                }
                catch (Exception error)
                {
                    CrashGuard.Record(error, "DuoVerification.Loaded");
                    Finish(null, new Failed(true));
                }
            };

            return browser;
        }
    }
}
