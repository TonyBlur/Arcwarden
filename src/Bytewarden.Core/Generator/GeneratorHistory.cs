using System.Security.Cryptography;
using System.Text;

namespace Bytewarden.Core;

public sealed record GeneratedValue(long Id, DateTimeOffset When, string Value);

public sealed class GeneratorHistory : IDisposable
{
    private readonly List<(long Id, DateTimeOffset When, string Ciphertext)> _history = [];
    private ProcessProtectedKey? _key;
    private long _sequence;

    public void Add(string value)
    {
        if (_key is null)
        {
            var key = RandomNumberGenerator.GetBytes(64);
            try { _key = ProcessProtectedKey.Seal(key); }
            finally { CryptographicOperations.ZeroMemory(key); }
        }
        if (_key?.Open() is not { } open) return;
        var bytes = Encoding.UTF8.GetBytes(value);
        try
        {
            _history.Insert(0, (++_sequence, DateTimeOffset.Now, BitwardenCrypto.EncryptMessage(bytes, open)));
            if (_history.Count > 30) _history.RemoveAt(30);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
            CryptographicOperations.ZeroMemory(open);
        }
    }

    public GeneratedValue[] Read()
    {
        if (_key?.Open() is not { } open) return [];
        try { return _history.Select(item => new GeneratedValue(item.Id, item.When, BitwardenCrypto.DecryptText(item.Ciphertext, open) ?? "")).ToArray(); }
        finally { CryptographicOperations.ZeroMemory(open); }
    }

    public string? ReadValue(long id)
    {
        var item = _history.Find(item => item.Id == id);
        if (item.Ciphertext is null || _key?.Open() is not { } open) return null;
        try { return BitwardenCrypto.DecryptText(item.Ciphertext, open); }
        finally { CryptographicOperations.ZeroMemory(open); }
    }

    public void Clear()
    {
        _history.Clear();
        _key?.Dispose();
        _key = null;
    }

    public void Dispose() => Clear();
}
