using System.Net.Http;

namespace VulnerableApi.Services;

/// <summary>Conversa com um gateway de pagamento externo via HTTPS, com a validação desligada.</summary>
public class PaymentGatewayClient
{
    private readonly HttpClient _client;

    // R2: chave de API de terceiro hardcoded.
    private const string GatewayApiKey = "CHAVE_DEMO_GATEWAY_NAO_USAR_g7h8i9";

    public PaymentGatewayClient()
    {
        var handler = new HttpClientHandler();

        // R6: aceita QUALQUER certificado TLS, anula o HTTPS e permite ataque MITM.
        handler.ServerCertificateCustomValidationCallback = (message, cert, chain, errors) => true;

        _client = new HttpClient(handler);
        _client.DefaultRequestHeaders.Add("X-Api-Key", GatewayApiKey);
    }

    public async Task<string> ChargeAsync(decimal amount)
    {
        var response = await _client.PostAsync(
            "https://gateway.example.com/charge",
            new StringContent($"{{\"amount\": {amount}}}"));
        return await response.Content.ReadAsStringAsync();
    }
}
