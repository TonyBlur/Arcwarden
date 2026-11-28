using Arcwarden.Core;

internal sealed class TransferProgressProbe(Action<FileTransferProgress>? onReport = null) : IProgress<FileTransferProgress>
{
    internal List<FileTransferProgress> Reports { get; } = [];

    public void Report(FileTransferProgress value)
    {
        Reports.Add(value);
        onReport?.Invoke(value);
    }

    internal void Check(FileTransferStage stage, long expected, bool intermediate)
    {
        var steps = Reports.Where(value => value.Stage == stage && value.TotalBytes == expected)
            .Select(value => value.BytesProcessed).ToArray();
        if (steps.Length < 2 || steps[0] != 0 || steps[^1] != expected
            || !steps.SequenceEqual(steps.Order()) || intermediate && !steps.Any(value => value > 0 && value < expected))
            throw new InvalidOperationException($"Incorrect progress reported for {stage}: expected {expected} bytes but saw [{string.Join(", ", steps)}].");
    }
}
