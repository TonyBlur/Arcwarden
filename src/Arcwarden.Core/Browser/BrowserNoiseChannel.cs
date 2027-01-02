using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace Arcwarden.Core;

// The browser SDK's Noise NN responder. Platform cryptography performs all
// P-256 and AES-GCM operations. The channel is scoped to one native port.
internal sealed class BrowserNoiseChannel : IDisposable
{
    public const string CipherSuite = "Noise_NN_P256_AESGCM_SHA256";
    public const int PublicKeySize = 65;
    public const int TagSize = 16;
    private static readonly ECCurve Curve = ECCurve.NamedCurves.nistP256;
    private readonly Lock _gate = new();
    private AesGcm? _receiver;
    private AesGcm? _sender;
    private ulong _received;
    private ulong _sent;

    public bool IsEstablished
    {
        get { lock (_gate) return _receiver is not null && _sender is not null; }
    }

    public byte[] AcceptHandshake(ReadOnlySpan<byte> initiator)
    {
        if (initiator.Length != PublicKeySize || initiator[0] != 4) throw new CryptographicException();
        using var peer = ECDiffieHellman.Create(new ECParameters
        {
            Curve = Curve,
            Q = new ECPoint { X = initiator[1..33].ToArray(), Y = initiator[33..].ToArray() },
        });
        using var responder = ECDiffieHellman.Create(Curve);
        var point = responder.ExportParameters(false).Q;
        var reply = new byte[PublicKeySize + TagSize];
        reply[0] = 4;
        point.X!.CopyTo(reply.AsSpan(1, 32));
        point.Y!.CopyTo(reply.AsSpan(33, 32));

        // Noise NN sends e, then e and ee. Its prologue and both handshake
        // payloads are empty, but the empty inputs still enter the transcript.
        Span<byte> initial = stackalloc byte[32];
        initial.Clear();
        Encoding.ASCII.GetBytes(CipherSuite.AsSpan(), initial);
        var hash = SHA256.HashData(initial);
        hash = MixHash(hash, initiator);
        hash = SHA256.HashData(hash);
        hash = MixHash(hash, reply.AsSpan(0, PublicKeySize));

        using var peerKey = peer.PublicKey;
        var shared = responder.DeriveRawSecretAgreement(peerKey);
        Span<byte> chainingKey = stackalloc byte[32];
        Span<byte> handshakeKey = stackalloc byte[32];
        Span<byte> receiveKey = stackalloc byte[32];
        Span<byte> sendKey = stackalloc byte[32];
        try
        {
            Split(initial, shared, chainingKey, handshakeKey);
            using var handshake = new AesGcm(handshakeKey, TagSize);
            Span<byte> nonce = stackalloc byte[12];
            nonce.Clear();
            handshake.Encrypt(nonce, [], [], reply.AsSpan(PublicKeySize), hash);
            Split(chainingKey, [], receiveKey, sendKey);
            var nextReceiver = new AesGcm(receiveKey, TagSize);
            var nextSender = new AesGcm(sendKey, TagSize);
            lock (_gate)
            {
                DisposeLocked();
                _receiver = nextReceiver;
                _sender = nextSender;
            }
            return reply;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(shared);
            CryptographicOperations.ZeroMemory(chainingKey);
            CryptographicOperations.ZeroMemory(handshakeKey);
            CryptographicOperations.ZeroMemory(receiveKey);
            CryptographicOperations.ZeroMemory(sendKey);
        }
    }

    public byte[]? Decrypt(ulong counter, ReadOnlySpan<byte> frame)
    {
        lock (_gate)
        {
            if (_receiver is null || counter <= _received || counter == ulong.MaxValue || frame.Length < TagSize) return null;
            Span<byte> nonce = stackalloc byte[12];
            WriteNonce(nonce, counter);
            var clear = new byte[frame.Length - TagSize];
            try
            {
                _receiver.Decrypt(nonce, frame[..^TagSize], frame[^TagSize..], clear);
                _received = counter;
                return clear;
            }
            catch (AuthenticationTagMismatchException)
            {
                CryptographicOperations.ZeroMemory(clear);
                return null;
            }
        }
    }

    public (ulong Counter, byte[] Frame) Encrypt(ReadOnlySpan<byte> clear) =>
        TryEncrypt(clear) ?? throw new CryptographicException();

    public (ulong Counter, byte[] Frame)? TryEncrypt(ReadOnlySpan<byte> clear)
    {
        lock (_gate)
        {
            if (_sender is null || _sent >= ulong.MaxValue - 1) return null;
            var counter = ++_sent;
            Span<byte> nonce = stackalloc byte[12];
            WriteNonce(nonce, counter);
            var result = new byte[clear.Length + TagSize];
            _sender.Encrypt(nonce, clear, result.AsSpan(0, clear.Length), result.AsSpan(clear.Length));
            return (counter, result);
        }
    }

    public void Dispose()
    {
        lock (_gate) DisposeLocked();
    }

    private void DisposeLocked()
    {
        _receiver?.Dispose();
        _sender?.Dispose();
        _receiver = null;
        _sender = null;
        _received = 0;
        _sent = 0;
    }

    private static byte[] MixHash(ReadOnlySpan<byte> hash, ReadOnlySpan<byte> data)
    {
        Span<byte> input = stackalloc byte[32 + PublicKeySize];
        hash.CopyTo(input);
        data.CopyTo(input[32..]);
        return SHA256.HashData(input[..(32 + data.Length)]);
    }

    private static void Split(ReadOnlySpan<byte> salt, ReadOnlySpan<byte> input, Span<byte> first, Span<byte> second)
    {
        Span<byte> prk = stackalloc byte[32];
        Span<byte> expansion = stackalloc byte[33];
        try
        {
            HMACSHA256.HashData(salt, input, prk);
            HMACSHA256.HashData(prk, [1], first);
            first.CopyTo(expansion);
            expansion[32] = 2;
            HMACSHA256.HashData(prk, expansion, second);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(prk);
            CryptographicOperations.ZeroMemory(expansion);
        }
    }

    private static void WriteNonce(Span<byte> nonce, ulong counter)
    {
        nonce[..4].Clear();
        BinaryPrimitives.WriteUInt64BigEndian(nonce[4..], counter);
    }
}
