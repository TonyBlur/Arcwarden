using System.Text.Json;
using System.Text.Json.Serialization;

namespace Bytewarden;

internal sealed class LanguagePreferenceConverter : JsonConverter<string>
{
    public override string Read(ref Utf8JsonReader reader, Type type, JsonSerializerOptions options)
    {
        if (reader.TokenType == JsonTokenType.String) return AppLanguages.Normalize(reader.GetString());
        if (reader.TokenType == JsonTokenType.Number && reader.TryGetInt32(out var legacy))
            return legacy switch { 0 => "zh-CN", 1 => AppLanguages.Default, _ => AppLanguages.System };
        reader.Skip();
        return AppLanguages.System;
    }

    public override void Write(Utf8JsonWriter writer, string value, JsonSerializerOptions options) =>
        writer.WriteStringValue(AppLanguages.Normalize(value));
}
