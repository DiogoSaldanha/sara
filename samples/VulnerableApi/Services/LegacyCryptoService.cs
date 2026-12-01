using System.Security.Cryptography;
using System.Text;

namespace VulnerableApi.Services;

/// <summary>Criptografa dados para armazenamento, usando primitivas que não deveriam ser usadas.</summary>
public class LegacyCryptoService
{
    // Observação: chave/IV simétricos hardcoded como byte[]. É uma fraqueza real, mas
    // fora do escopo do R2 (que mira segredos em string). Registrado aqui como uma
    // limitação conhecida / regra futura, não contabilizado no gabarito desta PoC.
    private static readonly byte[] Key = Encoding.UTF8.GetBytes("1234567890123456");
    private static readonly byte[] Iv = Encoding.UTF8.GetBytes("abcdefghijklmnop");

    public byte[] Encrypt(string plaintext)
    {
        // R3: DES é uma cifra quebrada de 56 bits, e o modo ECB expõe padrões do texto claro.
        using var des = DES.Create();
        des.Mode = CipherMode.ECB;
        des.Key = Key[..8];

        using var encryptor = des.CreateEncryptor();
        byte[] bytes = Encoding.UTF8.GetBytes(plaintext);
        return encryptor.TransformFinalBlock(bytes, 0, bytes.Length);
    }

    public string Fingerprint(string content)
    {
        // R3: MD5 usado como fingerprint de conteúdo.
        using var md5 = new MD5CryptoServiceProvider();
        return Convert.ToHexString(md5.ComputeHash(Encoding.UTF8.GetBytes(content)));
    }
}
