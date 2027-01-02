using System.Buffers;
using System.Formats.Cbor;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Arcwarden.Core;

internal sealed class BitwardenCipherBlob : IDisposable
{
    private const int MaxEncodedLength = 4 * 1024 * 1024 + 2048;
    private const int MaxDepth = 16;
    private readonly JsonDocument _document;
    private readonly ArrayBufferWriter<byte> _buffer;

    private BitwardenCipherBlob(JsonDocument document, ArrayBufferWriter<byte> buffer)
    {
        _document = document;
        _buffer = buffer;
    }

    public JsonElement Content => _document.RootElement.Object("content");
    public JsonElement TypeData => Content.Object("typeData");
    public JsonObject CloneContent() => JsonNode.Parse(_buffer.WrittenSpan)!["content"]!.AsObject();

    public static bool IsPresent(JsonElement cipher)
    {
        if (cipher.Text("data") is not { Length: > 0 } data) return false;
        if (cipher.Text("name") is null || data.Length > MaxEncodedLength) return true;
        try
        {
            using var document = JsonDocument.Parse(data);
            return document.RootElement.ValueKind != JsonValueKind.Object
                || document.RootElement.TryGetProperty("format_version", out _)
                || document.RootElement.TryGetProperty("wrapped_cek", out _);
        }
        catch (JsonException) { return true; }
    }

    public static BitwardenCipherBlob Open(string value, ReadOnlySpan<byte> itemKey, string expectedType)
    {
        if (value.Length > MaxEncodedLength) throw Invalid();
        try
        {
            using var envelope = JsonDocument.Parse(value, new JsonDocumentOptions { MaxDepth = 3 });
            var root = envelope.RootElement;
            if (root.ValueKind != JsonValueKind.Object || root.EnumerateObject().Count() != 3
                || !root.TryGetProperty("format_version", out var version) || version.ValueKind != JsonValueKind.Number
                || !version.TryGetInt32(out var number) || number != 1
                || !root.TryGetProperty("wrapped_cek", out var wrapped) || wrapped.ValueKind != JsonValueKind.String
                || !root.TryGetProperty("envelope", out var data) || data.ValueKind != JsonValueKind.String)
                throw Invalid();

            var clear = BitwardenCoseCrypto.UnsealVaultItem(data.GetString()!, wrapped.GetString()!, itemKey);
            try { return ReadContent(clear, expectedType); }
            finally { CryptographicOperations.ZeroMemory(clear); }
        }
        catch (Exception error) when (error is JsonException or CborContentException or FormatException or InvalidOperationException or OverflowException)
        { throw Invalid(error); }
    }

    public static string Seal(JsonObject content, ReadOnlySpan<byte> itemKey)
    {
        var writer = new CborWriter();
        writer.WriteStartMap(2);
        writer.WriteTextString("version");
        writer.WriteTextString("1");
        writer.WriteTextString("content");
        WriteValue(writer, content, 0);
        writer.WriteEndMap();
        var bytes = writer.Encode();
        writer.Reset();
        try
        {
            var (envelope, wrappedKey) = BitwardenCoseCrypto.SealVaultItem(bytes, itemKey);
            return new JsonObject { ["format_version"] = 1, ["wrapped_cek"] = wrappedKey, ["envelope"] = envelope }.ToJsonString();
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    private static void WriteValue(CborWriter writer, JsonNode? node, int depth)
    {
        if (depth >= MaxDepth) throw Invalid();
        switch (node)
        {
            case JsonObject map:
                writer.WriteStartMap(map.Count);
                foreach (var (name, value) in map)
                {
                    writer.WriteTextString(name);
                    WriteValue(writer, value, depth + 1);
                }
                writer.WriteEndMap();
                break;
            case JsonArray array:
                writer.WriteStartArray(array.Count);
                foreach (var value in array) WriteValue(writer, value, depth + 1);
                writer.WriteEndArray();
                break;
            case JsonValue value when value.TryGetValue<string>(out var text): writer.WriteTextString(text); break;
            case JsonValue value when value.TryGetValue<bool>(out var flag): writer.WriteBoolean(flag); break;
            case JsonValue value when value.TryGetValue<int>(out var integer): writer.WriteInt32(integer); break;
            case JsonValue value when value.TryGetValue<long>(out var number): writer.WriteInt64(number); break;
            case JsonValue value when value.TryGetValue<ulong>(out var positive): writer.WriteUInt64(positive); break;
            case JsonValue value when value.TryGetValue<DateTimeOffset>(out var date):
                writer.WriteTextString(date.ToString("O", System.Globalization.CultureInfo.InvariantCulture));
                break;
            case null: writer.WriteNull(); break;
            default: throw Invalid();
        }
    }


    private static BitwardenCipherBlob ReadContent(byte[] clear, string expectedType)
    {
        var reader = new CborReader(clear, CborConformanceMode.Strict);
        var buffer = new ArrayBufferWriter<byte>(Math.Max(clear.Length, 64));
        JsonDocument? document = null;
        try
        {
            using (var writer = new Utf8JsonWriter(buffer))
                CopyValue(reader, writer, 0);
            if (reader.BytesRemaining != 0) throw Invalid();
            document = JsonDocument.Parse(buffer.WrittenMemory, new JsonDocumentOptions { MaxDepth = MaxDepth });
            var root = document.RootElement;
            var content = root.Object("content");
            if (root.Text("version") != "1" || content.Text("name") is null
                || content.Object("typeData").Text("type") != expectedType)
                throw Invalid();
            return new(document, buffer);
        }
        catch
        {
            document?.Dispose();
            buffer.Clear();
            throw;
        }
    }

    private static void CopyValue(CborReader reader, Utf8JsonWriter writer, int depth)
    {
        if (depth >= MaxDepth) throw Invalid();
        switch (reader.PeekState())
        {
            case CborReaderState.StartMap:
                reader.ReadStartMap();
                writer.WriteStartObject();
                while (reader.PeekState() != CborReaderState.EndMap)
                {
                    writer.WritePropertyName(reader.ReadTextString());
                    CopyValue(reader, writer, depth + 1);
                }
                reader.ReadEndMap();
                writer.WriteEndObject();
                break;
            case CborReaderState.StartArray:
                reader.ReadStartArray();
                writer.WriteStartArray();
                while (reader.PeekState() != CborReaderState.EndArray) CopyValue(reader, writer, depth + 1);
                reader.ReadEndArray();
                writer.WriteEndArray();
                break;
            case CborReaderState.TextString: writer.WriteStringValue(reader.ReadTextString()); break;
            case CborReaderState.UnsignedInteger: writer.WriteNumberValue(reader.ReadUInt64()); break;
            case CborReaderState.NegativeInteger: writer.WriteNumberValue(reader.ReadInt64()); break;
            case CborReaderState.Boolean: writer.WriteBooleanValue(reader.ReadBoolean()); break;
            case CborReaderState.Null: reader.ReadNull(); writer.WriteNullValue(); break;
            default: throw Invalid();
        }
    }

    public void Dispose()
    {
        _document.Dispose();
        _buffer.Clear();
    }

    private static CryptographicException Invalid(Exception? inner = null) =>
        new("Invalid or unsupported Bitwarden encrypted item.", inner);
}
