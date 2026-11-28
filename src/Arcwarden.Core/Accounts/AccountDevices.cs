using System.Globalization;
using System.Text.Json;

namespace Arcwarden.Core;

internal sealed record AccountDevice(string Id, string? Name, int? Type, bool IsCurrent,
    DateTimeOffset? FirstLogin, DateTimeOffset? LastActive, Guid? PendingRequest)
{
    internal static AccountDevice? Parse(JsonElement data, Guid currentDevice, DateTimeOffset now)
    {
        if (data.Text("id") is not { Length: > 0 and <= 160 } id || string.IsNullOrWhiteSpace(id) || id.Any(char.IsControl))
            return null;

        var typeValue = data.Field("type");
        int? type = typeValue.ValueKind == JsonValueKind.Number && typeValue.TryGetInt32(out var number) ? number : null;
        var name = data.Text("name")?.Trim();
        if (name is not { Length: > 0 and <= 80 } || name.Any(character =>
            char.IsControl(character) || char.GetUnicodeCategory(character) == UnicodeCategory.Format))
            name = null;

        var request = data.Object("devicePendingAuthRequest");
        Guid? pending = Guid.TryParse(request.Text("id"), out var requestId) && requestId != Guid.Empty
            && ReadTime(request, "creationDate") is { } requestedAt && requestedAt > now.AddMinutes(-15)
            ? requestId : null;
        var isCurrent = Guid.TryParse(data.Text("identifier"), out var identifier) && identifier == currentDevice;
        return new(id, name, type, isCurrent, ReadTime(data, "creationDate"), ReadTime(data, "lastActivityDate"), pending);

        DateTimeOffset? ReadTime(JsonElement value, string name) =>
            DateTimeOffset.TryParse(value.Text(name), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var time)
                && time <= now.AddMinutes(1) ? time : null;
    }
}

public sealed partial class VaultSession
{
    internal Task<AccountDevice[]> ReadAccountDevicesAsync(Guid currentDevice, CancellationToken cancellation)
    {
        if (currentDevice == Guid.Empty) throw new VaultInputException();
        long epoch;
        lock (_state) epoch = _itemAccessEpoch;
        return WithAccessAsync(async token =>
        {
            var result = await _client.FetchDeviceDataAsync(_account, token, "devices", cancellation).ConfigureAwait(false);
            var entries = result.Field("data");
            if (entries.ValueKind != JsonValueKind.Array || entries.GetArrayLength() > 1024)
                throw new BitwardenException(BitwardenProblem.InvalidServerResponse);

            var now = DateTimeOffset.UtcNow;
            var devices = entries.EnumerateArray().Select(entry => AccountDevice.Parse(entry, currentDevice, now))
                .OfType<AccountDevice>().DistinctBy(device => device.Id, StringComparer.OrdinalIgnoreCase)
                .OrderByDescending(device => device.IsCurrent).ThenByDescending(device => device.LastActive ?? device.FirstLogin)
                .ToArray();
            cancellation.ThrowIfCancellationRequested();
            lock (_state)
                if (epoch != _itemAccessEpoch || _key is null) throw new VaultInputException();
            return devices;
        }, cancellation, allowV2: true, accessEpoch: epoch);
    }
}
