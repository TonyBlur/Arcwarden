using System.Globalization;
using System.Text;

namespace Arcwarden.Core;

public static class CrashDiagnostics
{
    public const string LogFileName = "crash.log";
    public const int DefaultMaxBytes = 64 * 1024;
    private const int MaxDepth = 5;
    private const int MaxAggregateBranches = 4;
    private const int MaxFramesPerException = 32;
    private const int MaxLineLength = 240;
    private static readonly Lock WriteLock = new();

    // Never include Exception.Message, Exception.Data, file paths, URLs, emails,
    // or user input. Only exception types, HRESULTs, and stripped stack frames.
    public static string Format(Exception exception, string source, string appVersion,
        string osVersion, bool packaged, DateTimeOffset timestamp)
    {
        ArgumentNullException.ThrowIfNull(exception);
        var builder = new StringBuilder(512);
        builder.Append("=== ")
            .Append(timestamp.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture))
            .Append(" | ").Append(SanitizeHeaderToken(source))
            .Append(" | v").Append(SanitizeHeaderToken(appVersion))
            .Append(" | ").Append(packaged ? "MSIX" : "Unpackaged")
            .Append(" | ").Append(SanitizeHeaderToken(osVersion))
            .AppendLine(" ===");
        AppendException(builder, exception, depth: 0);
        builder.AppendLine();
        return builder.ToString();
    }

    private static void AppendException(StringBuilder builder, Exception exception, int depth)
    {
        var indent = new string(' ', depth * 2);
        builder.Append(indent)
            .Append(exception.GetType().FullName ?? exception.GetType().Name)
            .Append(" (0x")
            .Append(exception.HResult.ToString("X8", CultureInfo.InvariantCulture))
            .AppendLine(")");

        if (!string.IsNullOrEmpty(exception.StackTrace))
        {
            var frames = 0;
            foreach (var rawLine in exception.StackTrace.Split('\n'))
            {
                if (frames >= MaxFramesPerException)
                {
                    builder.Append(indent).AppendLine("  ... (truncated)");
                    break;
                }
                var sanitized = SanitizeStackLine(rawLine);
                if (sanitized.Length == 0) continue;
                builder.Append(indent).Append("  ").AppendLine(sanitized);
                frames++;
            }
        }

        if (depth >= MaxDepth) return;
        if (exception is AggregateException aggregate && aggregate.InnerExceptions.Count > 0)
        {
            var count = Math.Min(aggregate.InnerExceptions.Count, MaxAggregateBranches);
            for (var i = 0; i < count; i++)
                AppendException(builder, aggregate.InnerExceptions[i], depth + 1);
            if (aggregate.InnerExceptions.Count > count)
                builder.Append(indent).Append("  ... +").Append(aggregate.InnerExceptions.Count - count).AppendLine(" inner exception(s)");
        }
        else if (exception.InnerException is { } inner)
        {
            AppendException(builder, inner, depth + 1);
        }
    }

    internal static string SanitizeStackLine(string rawLine)
    {
        var line = rawLine.Trim();
        if (line.Length == 0) return string.Empty;

        // Strip source file paths emitted by debug symbols (" in C:\...\File.cs:line 42" or localized equivalents).
        var pathMarker = FindFilePathMarker(line);
        if (pathMarker >= 0)
            line = line[..pathMarker].TrimEnd();

        if (line.Length > MaxLineLength)
            line = line[..MaxLineLength];
        return line;
    }

    private static int FindFilePathMarker(string line)
    {
        // Match drive-letter paths (" in C:\..." / " 在 D:\...") or Unix rooted paths (" in /...")
        for (var i = 0; i < line.Length - 2; i++)
        {
            if (char.IsAsciiLetter(line[i]) && line[i + 1] == ':' && line[i + 2] is '\\' or '/')
                return BacktrackPreposition(line, i);
            if (line[i] == '\\' && line[i + 1] == '\\')
                return BacktrackPreposition(line, i);
        }
        var unixIn = line.IndexOf(" in /", StringComparison.Ordinal);
        return unixIn >= 0 ? unixIn : -1;
    }

    private static int BacktrackPreposition(string line, int pathStart)
    {
        var index = pathStart;
        while (index > 0 && line[index - 1] == ' ') index--;
        var wordEnd = index;
        while (index > 0 && !char.IsWhiteSpace(line[index - 1])) index--;
        var word = line.AsSpan(index, wordEnd - index);
        if (word.Equals("in", StringComparison.OrdinalIgnoreCase)
            || word.Equals("位置", StringComparison.Ordinal)
            || word.Equals("在", StringComparison.Ordinal))
        {
            return index;
        }
        return pathStart;
    }

    private static string SanitizeHeaderToken(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return "unknown";
        var trimmed = value.Trim();
        var builder = new StringBuilder(Math.Min(trimmed.Length, 80));
        foreach (var ch in trimmed)
        {
            if (builder.Length >= 80) break;
            if (ch is '\r' or '\n' or '|') builder.Append(' ');
            else if (!char.IsControl(ch)) builder.Append(ch);
        }
        return builder.Length == 0 ? "unknown" : builder.ToString();
    }

    public static bool TryAppend(string appDataDirectory, string entry, int maxBytes = DefaultMaxBytes)
    {
        if (string.IsNullOrWhiteSpace(appDataDirectory) || !Path.IsPathFullyQualified(appDataDirectory)
            || string.IsNullOrEmpty(entry) || maxBytes < 1024)
            return false;

        lock (WriteLock)
        try
        {
            var root = Path.GetFullPath(appDataDirectory);
            Directory.CreateDirectory(root);
            if ((File.GetAttributes(root) & FileAttributes.ReparsePoint) != 0) return false;

            var logPath = Path.Combine(root, LogFileName);
            if (File.Exists(logPath) && (File.GetAttributes(logPath) & FileAttributes.ReparsePoint) != 0)
                return false;

            var existing = File.Exists(logPath) ? File.ReadAllText(logPath, Encoding.UTF8) : string.Empty;
            var combined = existing + entry;
            var bytes = Encoding.UTF8.GetBytes(combined);
            if (bytes.Length > maxBytes)
            {
                var start = bytes.Length - maxBytes;
                // Advance to a valid UTF-8 boundary and the start of the next line/entry.
                while (start < bytes.Length && (bytes[start] & 0b1100_0000) == 0b1000_0000) start++;
                var trimmed = Encoding.UTF8.GetString(bytes, start, bytes.Length - start);
                var nextHeader = trimmed.IndexOf("=== ", StringComparison.Ordinal);
                if (nextHeader > 0) trimmed = trimmed[nextHeader..];
                bytes = Encoding.UTF8.GetBytes(trimmed);
            }

            var tempPath = logPath + "." + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                File.WriteAllBytes(tempPath, bytes);
                File.Move(tempPath, logPath, overwrite: true);
            }
            finally
            {
                try { if (File.Exists(tempPath)) File.Delete(tempPath); }
                catch (Exception cleanup) when (cleanup is IOException or UnauthorizedAccessException) { }
            }
            return true;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return false;
        }
    }
}
