using System.Diagnostics;
using Arcwarden.Core;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Reactor;
using Microsoft.UI.Reactor.Core;
using Microsoft.UI.Reactor.Hosting;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using static Arcwarden.UiStyle;
using static Microsoft.UI.Reactor.Factories;

namespace Arcwarden;

internal sealed class FileTransferObserver(DispatcherQueue dispatcher, CancellationToken cancellation,
    Action<FileTransferProgress> publish) : IProgress<FileTransferProgress>, IDisposable
{
    private static readonly TimeSpan MinimumUpdateInterval = TimeSpan.FromMilliseconds(100);
    private FileTransferProgress? _previous;
    private long _lastUpdate;
    private volatile bool _disposed;

    public void Report(FileTransferProgress value)
    {
        if (_disposed || cancellation.IsCancellationRequested) return;
        var now = Stopwatch.GetTimestamp();
        if (_previous is { } previous && previous.Stage == value.Stage && previous.TotalBytes == value.TotalBytes
            && value.BytesProcessed != value.TotalBytes && Stopwatch.GetElapsedTime(_lastUpdate, now) < MinimumUpdateInterval)
            return;
        _previous = value;
        _lastUpdate = now;
        dispatcher.TryEnqueue(() =>
        {
            if (!_disposed && !cancellation.IsCancellationRequested) publish(value);
        });
    }

    public void Dispose() => _disposed = true;
}

internal static class FileTransferStatus
{
    internal static Element View(UiText text, FileTransferProgress progress, string fileName)
    {
        var stage = text.Get($"FileTransfer.{progress.Stage}");
        var fraction = progress.TotalBytes is > 0 ? Math.Clamp((double)progress.BytesProcessed / progress.TotalBytes.Value, 0, 1) : (double?)null;
        var status = fraction is { } known ? text.Format("FileTransfer.Percent", stage, known) : stage;
        var bar = new XamlHostElement(static () => new ProgressBar(), control =>
        {
            var progressBar = (ProgressBar)control;
            progressBar.IsIndeterminate = fraction is null;
            progressBar.Value = 100 * (fraction ?? 0);
            AutomationProperties.SetName(progressBar, $"{fileName} · {status}");
        });
        return VStack(6, Body(text.Format("FileTransfer.Status", fileName, status)).TextWrapping().Foreground(Theme.SecondaryText), bar);
    }
}
