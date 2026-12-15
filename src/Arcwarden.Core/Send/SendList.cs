using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Arcwarden.Core;

public sealed partial class VaultSession
{
    internal sealed record SendRecord(SendEntry Entry, string? AccessId, string? FileId,
        string? WrappedKey, string? EncryptedContent)
    {
        internal static SendRecord From(SendEntry entry, JsonElement cipher, JsonObject? submitted = null)
        {
            var file = cipher.Object("file");
            var content = entry.Type switch
            {
                0 => cipher.Object("text").Text("text") ?? (string?)submitted?["text"]?["text"],
                1 => file.Text("fileName") ?? (string?)submitted?["file"]?["fileName"],
                _ => null,
            };
            return new(entry, cipher.Text("accessId"), entry.Type == 1 ? file.Text("id") : null,
                cipher.Text("key") ?? (string?)submitted?["key"], content);
        }
    }

    internal SendList NewSendList(SendRecord record) => new(this, BeginSend(), [record]);

    internal sealed class SendList(VaultSession session, long epoch, SendRecord[] records)
    {
        private static readonly CompareInfo Compare = CultureInfo.InvariantCulture.CompareInfo;
        private const CompareOptions SearchOptions = CompareOptions.IgnoreCase | CompareOptions.IgnoreNonSpace;

        internal SendEntry[] Entries { get; } = records.Select(record => record.Entry).ToArray();

        internal SendList With(SendRecord replacement)
        {
            var index = Array.FindIndex(records, record => record.Entry.Id == replacement.Entry.Id);
            if (index < 0) return new(session, epoch, [replacement, .. records]);

            var updated = (SendRecord[])records.Clone();
            updated[index] = replacement;
            return new(session, epoch, updated);
        }

        internal SendList Without(Guid id) =>
            new(session, epoch, records.Where(record => record.Entry.Id != id).ToArray());

        internal Task<SendEntry[]> SearchAsync(string text, int? type, CancellationToken cancellation) =>
            Task.Run(() => Search(text.Trim(), type, cancellation), cancellation);

        private SendEntry[] Search(string text, int? type, CancellationToken cancellation)
        {
            session.EnsureSendAccess(epoch, allowOffline: true);
            var titles = new List<SendEntry>();
            var other = new List<SendEntry>();
            byte[]? key = null;
            try
            {
                foreach (var record in records)
                {
                    cancellation.ThrowIfCancellationRequested();
                    var entry = record.Entry;
                    if (type is not null && entry.Type != type) continue;
                    if (text.Length == 0 || Contains(entry.Name, text))
                    {
                        titles.Add(entry);
                        continue;
                    }

                    if (Contains(entry.PrivateNote, text) || MatchesIdentifier(record, text)
                        || MatchesContent(record, text, ref key))
                        other.Add(entry);
                }
                cancellation.ThrowIfCancellationRequested();
                session.EnsureSendAccess(epoch, allowOffline: true);
                titles.AddRange(other);
                return titles.ToArray();
            }
            finally { if (key is not null) CryptographicOperations.ZeroMemory(key); }
        }

        private static bool Contains(string? value, string text) =>
            value is not null && Compare.IndexOf(value, text, SearchOptions) >= 0;

        private static bool MatchesIdentifier(SendRecord record, string text) =>
            text.Length >= 8 && (record.Entry.Id.ToString("D").StartsWith(text, StringComparison.OrdinalIgnoreCase)
                || record.AccessId?.StartsWith(text, StringComparison.OrdinalIgnoreCase) == true
                || record.FileId?.StartsWith(text, StringComparison.OrdinalIgnoreCase) == true);

        private bool MatchesContent(SendRecord record, string text, ref byte[]? key)
        {
            if (record.EncryptedContent is not { } encrypted || record.WrappedKey is not { Length: > 0 } wrapped) return false;
            key ??= session.RequireSendKey(epoch, allowOffline: true);
            byte[]? secret = null;
            byte[]? contentKey = null;
            try
            {
                secret = DecryptSendSecret(wrapped, key);
                contentKey = SendContentKey(secret);
                return Contains(BitwardenCrypto.DecryptText(encrypted, contentKey), text);
            }
            catch (Exception error) when (error is CryptographicException or FormatException or BitwardenException)
            {
                return false;
            }
            finally
            {
                if (secret is not null) CryptographicOperations.ZeroMemory(secret);
                if (contentKey is not null) CryptographicOperations.ZeroMemory(contentKey);
            }
        }
    }
}
