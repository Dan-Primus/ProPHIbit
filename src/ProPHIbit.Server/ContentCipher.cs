using System.Security.Cryptography;
using System.Text;

namespace ProPHIbit.Server;

/// <summary>Encrypts originals with a key that never goes into the database.</summary>
public sealed class ContentCipher
{
    private const int NonceSize = 12, TagSize = 16;
    private readonly byte[] _key;

    public ContentCipher(IConfiguration config)
    {
        _key = Convert.FromBase64String(config["DataKey"] ?? "");
        if (_key.Length != 32)
            throw new InvalidOperationException("DataKey must be 32 bytes, base64 encoded.");
    }

    // The check ID is authenticated, so ciphertext can't be moved to another record unnoticed.
    public byte[] Encrypt(Guid checkId, string text)
    {
        var plain = Encoding.UTF8.GetBytes(text);
        var output = new byte[NonceSize + TagSize + plain.Length];
        var span = output.AsSpan();
        RandomNumberGenerator.Fill(span[..NonceSize]);
        using var aes = new AesGcm(_key, TagSize);
        aes.Encrypt(span[..NonceSize], plain, span[(NonceSize + TagSize)..], span.Slice(NonceSize, TagSize), checkId.ToByteArray());
        return output;
    }

    public string Decrypt(Guid checkId, byte[] data)
    {
        var span = data.AsSpan();
        var plain = new byte[data.Length - NonceSize - TagSize];
        using var aes = new AesGcm(_key, TagSize);
        aes.Decrypt(span[..NonceSize], span[(NonceSize + TagSize)..], span.Slice(NonceSize, TagSize), plain, checkId.ToByteArray());
        return Encoding.UTF8.GetString(plain);
    }
}
