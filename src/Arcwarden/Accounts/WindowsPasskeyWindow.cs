using System.Runtime.InteropServices;
using Arcwarden.Core;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;

namespace Arcwarden;

internal sealed partial class VaultWindow
{
    private readonly WindowsPasskeyRegistration? _passkeyRegistration = WindowsPasskeyRegistration.Load();
    private VaultSession? _sitePasskeySession;
    private bool _passkeyServerAvailable;
    private WindowsPasskeyDiscovery? _sitePasskeyDiscovery;

    private Action StartSitePasskeyServer(Window window, Action showWindow, Func<bool> viewReady, Action refresh)
    {
        if (_passkeyRegistration is not { } registration) return () => { };
        var dispatcher = window.DispatcherQueue;
        Task<WindowsPasskeyReply?> RunAsync(WindowsPasskeyRequest request, bool create, CancellationToken cancellation) =>
            DispatchAsync(dispatcher, () => HandleSitePasskeyAsync(window, showWindow, viewReady, refresh, request, create, cancellation),
                cancellation);

        try
        {
            var authenticator = new WindowsPasskeyAuthenticator(registration.ClassId,
                () => Volatile.Read(ref _sitePasskeySession)?.HasActiveSitePasskeySession == true,
                (request, cancellation) => RunAsync(request, true, cancellation),
                (request, cancellation) => RunAsync(request, false, cancellation),
                CrashGuard.Record);
            var server = WindowsPasskeyLocalServer.Start(registration.ClassId, authenticator);
            _passkeyServerAvailable = true;
            _ = Task.Run(registration.SyncMetadata);
            if (registration.CredentialCache is { } cache)
            {
                _sitePasskeyDiscovery = new(cache);
                _sitePasskeyDiscovery.Update(Volatile.Read(ref _sitePasskeySession));
            }
            window.Activated += WindowActivated;
            return () =>
            {
                window.Activated -= WindowActivated;
                _passkeyServerAvailable = false;
                Volatile.Write(ref _sitePasskeySession, null);
                var discovery = _sitePasskeyDiscovery;
                _sitePasskeyDiscovery = null;
                if (discovery is not null) _ = discovery.StopAsync();
                server.Dispose();
            };

            void WindowActivated(object sender, WindowActivatedEventArgs args)
            {
                if (args.WindowActivationState != WindowActivationState.Deactivated) _sitePasskeyDiscovery?.Signal();
            }
        }
        catch (Exception error) when (error is COMException or UnauthorizedAccessException or InvalidOperationException)
        {
            return () => { };
        }
    }

    private async Task StopSitePasskeyDiscoveryAsync()
    {
        if (_sitePasskeyDiscovery is not { } discovery) return;
        _sitePasskeyDiscovery = null;
        try { await discovery.StopAsync().WaitAsync(TimeSpan.FromSeconds(2)); }
        catch (TimeoutException) { }
    }

    private void RestartSitePasskeyDiscovery()
    {
        if (_passkeyServerAvailable && _passkeyRegistration?.CredentialCache is { } cache)
            _sitePasskeyDiscovery ??= new(cache);
    }

    private async Task<WindowsPasskeyReply?> HandleSitePasskeyAsync(Window window, Action showWindow, Func<bool> viewReady,
        Action refresh, WindowsPasskeyRequest request, bool create, CancellationToken cancellation)
    {
        var registration = create ? request.ReadRegistrationOptions() : null;
        var relyingParty = registration?.RelyingParty ?? (create ? null : request.ReadAssertionRelyingParty());
        if (relyingParty is null || _exitRequested || _preferences.ActiveAccountId is not { } accountId) return null;

        var text = new UiText(_preferences.Language);
        showWindow();
        VaultSession? session;
        do
        {
            if (_exitRequested || _preferences.ActiveAccountId != accountId) return null;
            cancellation.ThrowIfCancellationRequested();
            session = _sessions.GetValueOrDefault(accountId);
            if (session?.HasActiveSitePasskeySession == true && viewReady()) break;
            await Task.Delay(50, cancellation);
        } while (true);

        if (_browserPromptOpen || _sshApprovalOpen || window.Content is not FrameworkElement { XamlRoot: { } root }
            || VisualTreeHelper.GetOpenPopupsForXamlRoot(root).Any(popup => popup.Child is ContentDialog)) return null;
        if (session is null) return null;
        var epoch = _securityEpoch;
        var owner = WinRT.Interop.WindowNative.GetWindowHandle(window);
        bool Current() => !cancellation.IsCancellationRequested && epoch == Volatile.Read(ref _securityEpoch)
            && !Volatile.Read(ref _exitRequested) && ReferenceEquals(session, Volatile.Read(ref _sitePasskeySession))
            && session.HasActiveSitePasskeySession;

        if (registration is null)
        {
            var choices = await Task.Run(() => request.ReadAssertionChoices(session), cancellation);
            if (!Current() || choices.Count == 0) return null;
            var labels = choices.Select(choice => string.IsNullOrWhiteSpace(choice.UserName)
                ? choice.ItemName : $"{choice.ItemName} · {choice.UserName}").ToArray();
            var chosen = await SelectSitePasskeyAsync(window, text, false, relyingParty, null, labels, _ => false, Current, cancellation);
            if (chosen < 0 || !Current()) return null;
            var revision = session.Revision;
            var result = await Task.Run(() => request.GetAssertionAsync(session, owner, choices[chosen], cancellation), cancellation);
            if (!Current()) return null;
            if (session.Revision != revision) refresh();
            return result is null ? null : new(WindowsPasskeyResponse.GetAssertion(result), Current);
        }

        var targets = await Task.Run(() => session.ReadSitePasskeyTargets(relyingParty, registration.UserName), cancellation);
        if (!Current()) return null;
        var canCreate = session.CanCreateSitePasskey;
        var saveOptions = targets.Select(target => target.HasPasskey
            ? text.Format("SitePasskeys.ReplaceItem", target.ItemName) : target.ItemName).ToList();
        if (canCreate) saveOptions.Add(text.Get("SitePasskeys.NewLogin"));
        if (saveOptions.Count == 0) return null;
        var selection = await SelectSitePasskeyAsync(window, text, true, relyingParty, registration.UserName,
            saveOptions, index => index < targets.Count && targets[index].HasPasskey, Current, cancellation);
        if (selection < 0 || !Current()) return null;
        var selected = selection < targets.Count ? targets[selection] : null;
        var saved = await Task.Run(() => request.MakeCredentialAsync(session, owner, selected?.ItemId,
            selected?.HasPasskey == true, cancellation), cancellation);
        if (saved is null || !Current()) return null;
        refresh();
        return new(WindowsPasskeyResponse.MakeCredential(saved), Current);
    }

    private static async Task<int> SelectSitePasskeyAsync(Window window, UiText text, bool create, string site,
        string? user, IReadOnlyList<string> choices, Func<int, bool> replaces, Func<bool> current, CancellationToken cancellation)
    {
        if (window.Content is not FrameworkElement { XamlRoot: { } root } content || !current()) return -1;
        var selector = new ComboBox
        {
            Header = text.Get(create ? "SitePasskeys.SaveTo" : "SitePasskeys.UseLogin"),
            HorizontalAlignment = HorizontalAlignment.Stretch,
            ItemsSource = choices,
            SelectedIndex = choices.Count == 1 ? 0 : -1,
        };
        var details = new StackPanel { Spacing = 12 };
        details.Children.Add(new TextBlock
        {
            Text = user is null ? site : $"{site}\n{user}",
            TextWrapping = TextWrapping.Wrap,
        });
        details.Children.Add(selector);

        var dialog = new ContentDialog
        {
            XamlRoot = root, RequestedTheme = content.RequestedTheme,
            PrimaryButtonText = text.Get("Common.Continue"),
            CloseButtonText = text.Get("Common.Cancel"),
            DefaultButton = ContentDialogButton.Close,
        };
        DialogChrome.SetContent(dialog, text, text.Get(create ? "SitePasskeys.Save" : "SitePasskeys.SignIn"), details);
        void UpdateSelection()
        {
            dialog.IsPrimaryButtonEnabled = selector.SelectedIndex >= 0;
            dialog.PrimaryButtonText = text.Get(selector.SelectedIndex >= 0 && replaces(selector.SelectedIndex)
                ? "SitePasskeys.Replace" : "Common.Continue");
        }
        selector.SelectionChanged += (_, _) => UpdateSelection();
        UpdateSelection();

        using var monitor = new PeriodicTimer(TimeSpan.FromMilliseconds(200));
        async Task WatchAsync()
        {
            while (await monitor.WaitForNextTickAsync())
            {
                if (current()) continue;
                dialog.Hide();
                return;
            }
        }
        var watch = WatchAsync();
        using var registration = cancellation.Register(() => window.DispatcherQueue.TryEnqueue(() => dialog.Hide()));
        try
        {
            if (cancellation.IsCancellationRequested) return -1;
#pragma warning disable REACTOR_DIALOG_001 // WebAuthn returns a synchronous COM result across the dispatcher boundary.
            var result = await dialog.ShowAsync();
#pragma warning restore REACTOR_DIALOG_001
            return current() && result == ContentDialogResult.Primary ? selector.SelectedIndex : -1;
        }
        finally
        {
            monitor.Dispose();
            await watch;
        }
    }
}
