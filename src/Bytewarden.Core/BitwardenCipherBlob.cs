using System.Buffers;
using System.Formats.Cbor;
using System.Security.Cryptography;
using System.Text.Json;

namespace Bytewarden.Core;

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
        catch (Exception error) when (error is JsonException or CborContentException or InvalidOperationException or OverflowException)
        { throw Invalid(error); }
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
