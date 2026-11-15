using System.Text.Json;

namespace Bytewarden.Core;

public sealed partial class VaultSession
{
    private const int DisablePersonalExportPolicy = 10;
    private const int RestrictedItemTypesPolicy = 15;

    private bool PersonalExportDisabled() => _snapshot.Body.Array("policies")
        .Any(policy => policy.Number("type") == DisablePersonalExportPolicy && PolicyApplies(policy));

    private HashSet<int> RestrictedPersonalItemTypes()
    {
        var types = new HashSet<int>();
        foreach (var policy in _snapshot.Body.Array("policies"))
        {
            if (policy.Number("type") != RestrictedItemTypesPolicy || !PolicyApplies(policy)) continue;
            var data = policy.Field("data");
            if (data.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined) types.Add(3);
            else if (data.ValueKind == JsonValueKind.Array)
                foreach (var type in data.EnumerateArray())
                    if (type.ValueKind == JsonValueKind.Number && type.TryGetInt32(out var number)) types.Add(number);
        }
        return types;
    }
}
