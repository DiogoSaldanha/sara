using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using SafeApi.Services;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddControllers();
builder.Services.AddScoped<CryptoService>();

// Seguro: CORS restrito a uma origem conhecida.
builder.Services.AddCors(options =>
{
    options.AddDefaultPolicy(policy =>
        policy.WithOrigins("https://app.example.com").AllowAnyHeader().AllowAnyMethod());
});

var app = builder.Build();

// Seguro: força HTTPS e habilita HSTS. Sem página de exceção de desenvolvedor em produção.
app.UseHttpsRedirection();
app.UseHsts();

app.UseCors();
app.UseRouting();
app.MapControllers();

app.Run();
