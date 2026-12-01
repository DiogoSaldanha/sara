using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Mvc;

namespace VulnerableApi.Controllers;

[ApiController]
[Route("api/auth")]
public class AuthController : ControllerBase
{
    // R2: segredos hardcoded no código.
    private const string JwtSigningSecret = "9f8c2b1a-super-secret-signing-key-2024";
    private readonly string _apiKey = "CHAVE_DEMO_NAO_USAR_a1b2c3d4e5f6";

    [HttpPost("login")]
    public IActionResult Login([FromBody] string password)
    {
        // R3: senha com hash MD5 (quebrado).
        using var md5 = MD5.Create();
        byte[] hash = md5.ComputeHash(Encoding.UTF8.GetBytes(password));
        string hex = Convert.ToHexString(hash);

        if (hex == LookupStoredHash())
            return Ok(new { token = IssueToken() });

        return Unauthorized();
    }

    private string IssueToken()
    {
        // R3: SHA-1 é obsoleto para assinaturas.
        using var sha1 = SHA1.Create();
        byte[] mac = sha1.ComputeHash(Encoding.UTF8.GetBytes(JwtSigningSecret + DateTime.UtcNow.Ticks));
        return Convert.ToHexString(mac) + ":" + _apiKey;
    }

    private static string LookupStoredHash() => "0CC175B9C0F1B6A831C399E269772661";
}
