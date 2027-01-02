using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Arcwarden.Core;

internal static class PendingChangeKind
{
    public const string Create = "create";
    public const string Update = "update";
    public const string Favorite = "favorite";
    public const string Archive = "archive";
    public const string Unarchive = "unarchive";
    public const string Trash = "trash";
    public const string Restore = "restore";
    public const string Delete = "delete";
}

internal sealed record PendingVaultChange(
    Guid OpId,
    string Kind,
    Guid ItemId,
    string Method,
    string Path,
    string? PayloadJson,
    bool AllowV2,
    DateTimeOffset QueuedAt);

public sealed partial class VaultSession
{
    private readonly List<PendingVaultChange> _pendingChanges = [];
    private bool _hasLocalCacheChanges;

    public int PendingChangeCount { get { lock (_state) return _pendingChanges.Count; } }
    public bool HasPendingChanges { get { lock (_state) return _pendingChanges.Count > 0; } }
    public bool HasLocalCacheChanges { get { lock (_state) return _hasLocalCacheChanges || _pendingChanges.Count > 0; } }

    internal static bool IsNetworkFailure(Exception error, CancellationToken cancellation) =>
        error is BitwardenException { Problem: BitwardenProblem.Offline }
        || error is HttpRequestException { StatusCode: null }
        || (error is OperationCanceledException && !cancellation.IsCancellationRequested);

    internal static bool IsPreConnectFailure(Exception error) =>
        error is HttpRequestException
        {
            StatusCode: null,
            HttpRequestError: HttpRequestError.ConnectionError or HttpRequestError.NameResolutionError,
        };

    private static JsonElement ToJsonElement(JsonObject node)
    {
        using var doc = JsonDocument.Parse(node.ToJsonString());
        return doc.RootElement.Clone();
    }

    private Guid CommitOfflineCreate(VaultEditDraft draft, JsonObject payload, JsonObject request, string path,
        bool allowV2, long? accessEpoch)
    {
        lock (_state)
        {
            if (_disposed || _key is null || (accessEpoch is { } expected && expected != _itemAccessEpoch))
                throw new VaultInputException();
            var localId = Guid.NewGuid();
            var now = DateTimeOffset.UtcNow;
            var local = (JsonObject)payload.DeepClone();
            local["id"] = localId.ToString("D");
            local["object"] = "cipher";
            local["creationDate"] = now.ToString("O");
            local["revisionDate"] = now.ToString("O");
            local["edit"] = true;
            local["viewPassword"] = true;
            local["deletedDate"] = null;
            local["archivedDate"] = null;
            local["organizationUseTotp"] = false;
            local["favorite"] ??= false;
            if (draft.OrganizationId is not null && draft.CollectionIds is { } collections)
                local["collectionIds"] = new JsonArray(collections.Select(id => (JsonNode?)JsonValue.Create(id)).ToArray());

            _cipherIndex[localId] = ToJsonElement(local);
            _pendingChanges.Add(new PendingVaultChange(
                Guid.NewGuid(), PendingChangeKind.Create, localId, "POST", path,
                request.ToJsonString(), allowV2, now));
            _offline = true;
            _hasLocalCacheChanges = true;
            _cipherChangesSinceSync++;
            MarkLocalMutationLocked();
            return localId;
        }
    }

    private void CommitOfflineUpdate(Guid id, JsonObject payload, bool allowV2, long accessEpoch, bool isPersonalBlob)
    {
        lock (_state)
        {
            if (_disposed || _key is null || accessEpoch != _itemAccessEpoch)
                throw new VaultInputException();
            var existing = FindCipher(id);
            if (existing.ValueKind != JsonValueKind.Object)
                throw new VaultInputException();

            var now = DateTimeOffset.UtcNow;
            var merged = JsonNode.Parse(existing.GetRawText())!.AsObject();
            if (isPersonalBlob)
            {
                // Personal blob replaces legacy per-field properties.
                foreach (var property in EditableRequestFields)
                    if (property is not ("favorite" or "reprompt" or "archivedDate" or "folderId" or "organizationId" or "collectionIds"))
                        merged.Remove(property);
            }
            else
            {
                foreach (var section in TypeNames) merged.Remove(section);
            }

            foreach (var (key, value) in payload)
            {
                if (key is "lastKnownRevisionDate" or "attachments2") continue;
                merged[key] = value?.DeepClone();
            }
            if (payload["attachments2"] is JsonObject attachments2 && merged["attachments"] is JsonArray existingAttachments)
            {
                foreach (var node in existingAttachments)
                {
                    if (node is not JsonObject attObj) continue;
                    if (attObj["id"] is not JsonValue attIdVal || !attIdVal.TryGetValue<string>(out var attId)
                        || attachments2[attId] is not JsonObject rewrapped) continue;
                    if (rewrapped["fileName"] is { } fileName) attObj["fileName"] = fileName.DeepClone();
                    if (rewrapped["key"] is { } attKey) attObj["key"] = attKey.DeepClone();
                }
            }
            merged["id"] = id.ToString("D");
            merged["revisionDate"] = now.ToString("O");

            _cipherIndex[id] = ToJsonElement(merged);

            var createIndex = _pendingChanges.FindIndex(c => c.ItemId == id && c.Kind == PendingChangeKind.Create);
            if (createIndex >= 0)
            {
                var create = _pendingChanges[createIndex];
                var updatedPayload = (JsonObject)payload.DeepClone();
                updatedPayload.Remove("lastKnownRevisionDate");
                updatedPayload.Remove("attachments2");
                string nextJson;
                if (create.Path == "ciphers/create" && create.PayloadJson is not null
                    && JsonNode.Parse(create.PayloadJson) is JsonObject wrapper && wrapper["collectionIds"] is { } collectionIds)
                {
                    nextJson = new JsonObject
                    {
                        ["cipher"] = updatedPayload,
                        ["collectionIds"] = collectionIds.DeepClone(),
                    }.ToJsonString();
                }
                else
                {
                    nextJson = updatedPayload.ToJsonString();
                }
                _pendingChanges[createIndex] = create with { OpId = Guid.NewGuid(), PayloadJson = nextJson, AllowV2 = create.AllowV2 || allowV2, QueuedAt = now };
            }
            else
            {
                var updateIndex = _pendingChanges.FindIndex(c => c.ItemId == id && c.Kind == PendingChangeKind.Update);
                var queuedPayload = (JsonObject)payload.DeepClone();
                if (updateIndex >= 0)
                {
                    var prior = _pendingChanges[updateIndex];
                    if (prior.PayloadJson is not null && JsonNode.Parse(prior.PayloadJson) is JsonObject priorObj
                        && priorObj["lastKnownRevisionDate"] is { } originalRevision)
                    {
                        queuedPayload["lastKnownRevisionDate"] = originalRevision.DeepClone();
                    }
                    _pendingChanges[updateIndex] = prior with
                    {
                        OpId = Guid.NewGuid(),
                        PayloadJson = queuedPayload.ToJsonString(),
                        AllowV2 = prior.AllowV2 || allowV2,
                        QueuedAt = now,
                    };
                }
                else
                {
                    _pendingChanges.Add(new PendingVaultChange(
                        Guid.NewGuid(), PendingChangeKind.Update, id, "PUT", $"ciphers/{id}",
                        queuedPayload.ToJsonString(), allowV2, now));
                }
            }

            _offline = true;
            _hasLocalCacheChanges = true;
            _cipherChangesSinceSync++;
            MarkLocalMutationLocked();
        }
    }

    private void CommitOfflineMutation(Guid id, VaultMutation change, long accessEpoch)
    {
        lock (_state)
        {
            if (_disposed || _key is null || accessEpoch != _itemAccessEpoch)
                throw new VaultInputException();
            var existing = FindCipher(id);
            if (existing.ValueKind != JsonValueKind.Object || !CanMutate(existing, change))
                throw new VaultInputException();

            var now = DateTimeOffset.UtcNow;
            var createIndex = _pendingChanges.FindIndex(c => c.ItemId == id && c.Kind == PendingChangeKind.Create);

            if (change == VaultMutation.PermanentDelete)
            {
                _cipherIndex.Remove(id);
                _pendingChanges.RemoveAll(c => c.ItemId == id);
                if (createIndex < 0)
                {
                    _pendingChanges.Add(new PendingVaultChange(
                        Guid.NewGuid(), PendingChangeKind.Delete, id, "DELETE", $"ciphers/{id}", null, true, now));
                }
            }
            else
            {
                var updated = JsonNode.Parse(existing.GetRawText())!.AsObject();
                switch (change)
                {
                    case VaultMutation.Favorite:
                        var nextFavorite = existing.Field("favorite").ValueKind != JsonValueKind.True;
                        updated["favorite"] = nextFavorite;
                        updated["revisionDate"] = now.ToString("O");
                        if (createIndex >= 0)
                        {
                            UpdateQueuedCipherProperty(createIndex, "favorite", nextFavorite, now);
                        }
                        else
                        {
                            var updateIndex = _pendingChanges.FindIndex(c => c.ItemId == id && c.Kind == PendingChangeKind.Update);
                            if (updateIndex >= 0)
                                UpdateQueuedCipherProperty(updateIndex, "favorite", nextFavorite, now);
                            else
                            {
                                _pendingChanges.RemoveAll(c => c.ItemId == id && c.Kind == PendingChangeKind.Favorite);
                                var partial = new JsonObject
                                {
                                    ["folderId"] = existing.Text("folderId"),
                                    ["favorite"] = nextFavorite,
                                };
                                _pendingChanges.Add(new PendingVaultChange(
                                    Guid.NewGuid(), PendingChangeKind.Favorite, id, "PUT", $"ciphers/{id}/partial",
                                    partial.ToJsonString(), true, now));
                            }
                        }
                        break;
                    case VaultMutation.Archive:
                        updated["archivedDate"] = now.ToString("O");
                        updated["revisionDate"] = now.ToString("O");
                        _pendingChanges.RemoveAll(c => c.ItemId == id && c.Kind is PendingChangeKind.Archive or PendingChangeKind.Unarchive);
                        _pendingChanges.Add(new PendingVaultChange(
                            Guid.NewGuid(), PendingChangeKind.Archive, id, "PUT", $"ciphers/{id}/archive", null, true, now));
                        break;
                    case VaultMutation.Unarchive:
                        updated["archivedDate"] = null;
                        updated["revisionDate"] = now.ToString("O");
                        _pendingChanges.RemoveAll(c => c.ItemId == id && c.Kind is PendingChangeKind.Archive or PendingChangeKind.Unarchive);
                        if (createIndex < 0)
                        {
                            _pendingChanges.Add(new PendingVaultChange(
                                Guid.NewGuid(), PendingChangeKind.Unarchive, id, "PUT", $"ciphers/{id}/unarchive", null, true, now));
                        }
                        break;
                    case VaultMutation.Trash:
                        updated["deletedDate"] = now.ToString("O");
                        updated["revisionDate"] = now.ToString("O");
                        _pendingChanges.RemoveAll(c => c.ItemId == id && c.Kind is PendingChangeKind.Trash or PendingChangeKind.Restore);
                        _pendingChanges.Add(new PendingVaultChange(
                            Guid.NewGuid(), PendingChangeKind.Trash, id, "PUT", $"ciphers/{id}/delete", null, true, now));
                        break;
                    case VaultMutation.Restore:
                        updated["deletedDate"] = null;
                        updated["revisionDate"] = now.ToString("O");
                        _pendingChanges.RemoveAll(c => c.ItemId == id && c.Kind is PendingChangeKind.Trash or PendingChangeKind.Restore);
                        if (createIndex < 0)
                        {
                            _pendingChanges.Add(new PendingVaultChange(
                                Guid.NewGuid(), PendingChangeKind.Restore, id, "PUT", $"ciphers/{id}/restore", null, true, now));
                        }
                        break;
                    default:
                        throw new ArgumentOutOfRangeException(nameof(change));
                }
                _cipherIndex[id] = ToJsonElement(updated);
            }

            _offline = true;
            _hasLocalCacheChanges = true;
            _cipherChangesSinceSync++;
            MarkLocalMutationLocked();
        }
    }

    private void MarkLocalMutationLocked()
    {
        _displayDelta = null;
        _reusedPasswords = null;
        _passwordHealthReport = null;
        ClearAdvancedSearchIndexLocked();
        _revision++;
    }

    private void UpdateQueuedCipherProperty(int index, string property, JsonNode? value, DateTimeOffset now)
    {
        var entry = _pendingChanges[index];
        if (entry.PayloadJson is null || JsonNode.Parse(entry.PayloadJson) is not JsonObject obj) return;
        if (entry.Path == "ciphers/create" && obj["cipher"] is JsonObject inner)
            inner[property] = value;
        else
            obj[property] = value;
        _pendingChanges[index] = entry with { OpId = Guid.NewGuid(), PayloadJson = obj.ToJsonString(), QueuedAt = now };
    }

    private static bool IsPermanentRejection(HttpRequestException error) =>
        error.StatusCode is HttpStatusCode status
        && (int)status is >= 400 and < 500
        && status is not (HttpStatusCode.Unauthorized or HttpStatusCode.RequestTimeout or HttpStatusCode.TooManyRequests);

    private async Task FlushPendingChangesAsync(long epoch, CancellationToken cancellation)
    {
        while (true)
        {
            lock (_state)
            {
                if (_disposed || _key is null) throw new BitwardenException(BitwardenProblem.SessionExpired);
                if (epoch != _itemAccessEpoch || _pendingChanges.Count == 0) return;
            }

            var hasMore = await WithAccessAsync(async token =>
            {
                cancellation.ThrowIfCancellationRequested();
                PendingVaultChange current;
                lock (_state)
                {
                    if (_disposed || _key is null) throw new BitwardenException(BitwardenProblem.SessionExpired);
                    if (epoch != _itemAccessEpoch || _pendingChanges.Count == 0) return false;
                    current = _pendingChanges[0];
                    if (_v2Keys is not null && !current.AllowV2)
                        throw new BitwardenException(BitwardenProblem.UnsupportedEncryption);
                }

                var method = current.Method switch
                {
                    "POST" => HttpMethod.Post,
                    "PUT" => HttpMethod.Put,
                    "DELETE" => HttpMethod.Delete,
                    _ => throw new InvalidOperationException("Unsupported pending change method."),
                };
                JsonObject? payload = current.PayloadJson is null ? null : JsonNode.Parse(current.PayloadJson)?.AsObject();

                Guid remappedId = Guid.Empty;
                try
                {
                    if (current.Kind == PendingChangeKind.Create)
                    {
                        var response = await _client.SendAsync(_account, token, HttpMethod.Post, current.Path,
                            payload, cancellation, expectJson: true).ConfigureAwait(false);
                        if (Guid.TryParse(response.Text("id"), out var serverId) && serverId != Guid.Empty)
                            remappedId = serverId;
                    }
                    else if (current.Kind == PendingChangeKind.Update)
                    {
                        try
                        {
                            await _client.SendAsync(_account, token, HttpMethod.Put, current.Path,
                                payload, cancellation, expectJson: false).ConfigureAwait(false);
                        }
                        catch (HttpRequestException error) when (error.StatusCode is HttpStatusCode.BadRequest or HttpStatusCode.Conflict
                            && payload is not null && payload.ContainsKey("lastKnownRevisionDate"))
                        {
                            var retryPayload = (JsonObject)payload.DeepClone();
                            retryPayload.Remove("lastKnownRevisionDate");
                            await _client.SendAsync(_account, token, HttpMethod.Put, current.Path,
                                retryPayload, cancellation, expectJson: false).ConfigureAwait(false);
                        }
                        catch (HttpRequestException error) when (error.StatusCode == HttpStatusCode.NotFound && payload is not null)
                        {
                            // Item was deleted on another device while offline; recreate to avoid losing local edits.
                            var recreate = (JsonObject)payload.DeepClone();
                            recreate.Remove("lastKnownRevisionDate");
                            recreate.Remove("attachments2");
                            var orgId = recreate["organizationId"]?.GetValue<string>();
                            var isOrg = !string.IsNullOrEmpty(orgId);
                            var createPath = isOrg ? "ciphers/create" : "ciphers";
                            JsonObject createBody;
                            if (isOrg && recreate["collectionIds"] is JsonArray collections)
                            {
                                recreate.Remove("collectionIds");
                                createBody = new JsonObject { ["cipher"] = recreate, ["collectionIds"] = collections };
                            }
                            else
                            {
                                recreate.Remove("collectionIds");
                                createBody = recreate;
                            }
                            var response = await _client.SendAsync(_account, token, HttpMethod.Post, createPath,
                                createBody, cancellation, expectJson: true).ConfigureAwait(false);
                            if (Guid.TryParse(response.Text("id"), out var serverId) && serverId != Guid.Empty)
                                remappedId = serverId;
                        }
                    }
                    else
                    {
                        try
                        {
                            await _client.SendAsync(_account, token, method, current.Path,
                                payload, cancellation, expectJson: false).ConfigureAwait(false);
                        }
                        catch (HttpRequestException error) when (error.StatusCode == HttpStatusCode.NotFound)
                        {
                            // Item no longer exists on the server; drop the obsolete mutation.
                        }
                    }
                }
                catch (HttpRequestException error) when (IsPermanentRejection(error))
                {
                    // Permanent 4xx rejection (e.g., revoked org permission or obsolete mutation):
                    // drop the poison-pill entry so remaining offline writes and full sync can proceed.
                }

                lock (_state)
                {
                    if (_disposed) return false;
                    if (remappedId != Guid.Empty && remappedId != current.ItemId)
                    {
                        var oldText = current.ItemId.ToString("D");
                        var newText = remappedId.ToString("D");
                        if (_cipherIndex.Remove(current.ItemId, out var localCipher))
                        {
                            var remappedObj = JsonNode.Parse(localCipher.GetRawText())!.AsObject();
                            remappedObj["id"] = newText;
                            _cipherIndex[remappedId] = ToJsonElement(remappedObj);
                            MarkLocalMutationLocked();
                        }
                        for (var i = 0; i < _pendingChanges.Count; i++)
                        {
                            var next = _pendingChanges[i];
                            if (next.ItemId != current.ItemId) continue;
                            _pendingChanges[i] = next with
                            {
                                ItemId = remappedId,
                                Path = next.Path.Replace(oldText, newText, StringComparison.OrdinalIgnoreCase),
                            };
                        }
                    }

                    var exactIndex = _pendingChanges.FindIndex(c => c.OpId == current.OpId);
                    if (exactIndex >= 0)
                    {
                        _pendingChanges.RemoveAt(exactIndex);
                    }
                    else if (current.Kind == PendingChangeKind.Create && remappedId != Guid.Empty)
                    {
                        // A concurrent offline edit replaced the queued Create payload with a newer OpId while
                        // POST was in flight; convert it to an Update against remappedId so the newer edit is kept.
                        var mutatedCreate = _pendingChanges.FindIndex(c => c.ItemId == remappedId && c.Kind == PendingChangeKind.Create);
                        if (mutatedCreate >= 0)
                        {
                            var entry = _pendingChanges[mutatedCreate];
                            var updateBody = entry.PayloadJson;
                            if (entry.Path == "ciphers/create" && updateBody is not null
                                && JsonNode.Parse(updateBody) is JsonObject wrap && wrap["cipher"] is JsonObject inner)
                            {
                                if (wrap["collectionIds"] is { } cids) inner["collectionIds"] = cids.DeepClone();
                                updateBody = inner.ToJsonString();
                            }
                            _pendingChanges[mutatedCreate] = entry with
                            {
                                Kind = PendingChangeKind.Update,
                                Method = "PUT",
                                Path = $"ciphers/{remappedId:D}",
                                PayloadJson = updateBody,
                            };
                        }
                    }

                    return epoch == _itemAccessEpoch && _pendingChanges.Count > 0;
                }
            }, cancellation, allowOffline: true, allowV2: true, accessEpoch: epoch).ConfigureAwait(false);

            if (!hasMore) return;
        }
    }

    private PendingVaultChange[]? SnapshotPendingChanges() =>
        _pendingChanges.Count == 0 ? null : _pendingChanges.ToArray();

    private static void WritePendingChanges(Utf8JsonWriter writer, PendingVaultChange[] changes)
    {
        writer.WriteStartArray();
        foreach (var change in changes)
        {
            writer.WriteStartObject();
            writer.WriteString("opId", change.OpId);
            writer.WriteString("kind", change.Kind);
            writer.WriteString("itemId", change.ItemId);
            writer.WriteString("method", change.Method);
            writer.WriteString("path", change.Path);
            if (change.PayloadJson is not null) writer.WriteString("payload", change.PayloadJson);
            writer.WriteBoolean("allowV2", change.AllowV2);
            writer.WriteString("queuedAt", change.QueuedAt);
            writer.WriteEndObject();
        }
        writer.WriteEndArray();
    }

    private static PendingVaultChange[] ReadPendingChanges(JsonElement body)
    {
        if (body.Field("pendingChanges").ValueKind != JsonValueKind.Array) return [];
        var list = new List<PendingVaultChange>();
        foreach (var entry in body.Array("pendingChanges"))
        {
            if (entry.ValueKind != JsonValueKind.Object) continue;
            if (!Guid.TryParse(entry.Text("opId"), out var opId) || opId == Guid.Empty) continue;
            if (!Guid.TryParse(entry.Text("itemId"), out var itemId) || itemId == Guid.Empty) continue;
            var kind = entry.Text("kind");
            var method = entry.Text("method");
            var path = entry.Text("path");
            if (string.IsNullOrEmpty(kind) || string.IsNullOrEmpty(method) || string.IsNullOrEmpty(path)) continue;
            var queuedAt = DateTimeOffset.TryParse(entry.Text("queuedAt"), System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.RoundtripKind, out var parsed)
                ? parsed : DateTimeOffset.UtcNow;
            var allowV2 = entry.Field("allowV2").ValueKind == JsonValueKind.True;
            list.Add(new PendingVaultChange(opId, kind, itemId, method, path, entry.Text("payload"), allowV2, queuedAt));
        }
        return list.ToArray();
    }
}
