using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using VulnerableApi.Services;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddControllers();
builder.Services.AddScoped<LegacyCryptoService>();
builder.Services.AddScoped<PaymentGatewayClient>();

// R4: CORS liberado para qualquer origem.
builder.Services.AddCors(options =>
{
    options.AddDefaultPolicy(policy =>
        policy.AllowAnyOrigin().AllowAnyHeader().AllowAnyMethod());
});

var app = builder.Build();

// R4: página de exceção de desenvolvedor ligada incondicionalmente (expõe stack traces).
app.UseDeveloperExceptionPage();

app.UseCors();

// R4: repare que NÃO há app.UseHttpsRedirection() aqui.

app.UseRouting();
app.MapControllers();

app.Run();
