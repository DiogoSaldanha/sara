using System.Security.Cryptography;
using System.Text;

namespace SafeApi.Services;

/// <summary>Hash e criptografia usando primitivas modernas e aceitáveis.</summary>
public class CryptoService
{
    public string Fingerprint(string content)
    {
        // Seguro: SHA-256 no lugar de MD5/SHA-1.
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(content));
        return Convert.ToHexString(hash);
    }

    public (byte[] ciphertext, byte[] nonce, byte[] tag) Encrypt(byte[] key, string plaintext)
    {
        // Seguro: AES-GCM é criptografia autenticada; a chave é fornecida, não hardcoded.
        byte[] nonce = RandomNumberGenerator.GetBytes(AesGcm.NonceByteSizes.MaxSize);
        byte[] plaintextBytes = Encoding.UTF8.GetBytes(plaintext);
        byte[] ciphertext = new byte[plaintextBytes.Length];
        byte[] tag = new byte[AesGcm.TagByteSizes.MaxSize];

        using var aes = new AesGcm(key, AesGcm.TagByteSizes.MaxSize);
        aes.Encrypt(nonce, plaintextBytes, ciphertext, tag);

        return (ciphertext, nonce, tag);
    }
}
