using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Sara.Core;
using Sara.Framework;

namespace Sara.Rules;

/// <summary>
/// R4: configuração insegura (apenas no ponto de composição).
///
/// Procura em Program.cs / Startup.cs por:
///   * CORS liberado para qualquer origem (AllowAnyOrigin), pior ainda com credenciais;
///   * a página de exceção de desenvolvedor, que expõe stack traces se ficar ligada;
///   * um pipeline web que nunca chama UseHttpsRedirection().
/// Restringir esta regra ao ponto de composição já é consciência de framework:
/// essas chamadas só fazem sentido ali, o que evita ruído em outros lugares.
/// </summary>
public sealed class R4_InsecureConfiguration : SaraRule
{
    public override string Id => "SARA-R4";
    public override string Title => "Configuração insegura do ASP.NET";
    public override Severity Severity => Severity.Medium;
    public override string Cwe => "CWE-16";
    public override string Owasp => "API8:2023-Security Misconfiguration";

    private bool _sawHttpsRedirection;
    private bool _sawPipeline;
    private SyntaxNode? _pipelineAnchor;

    public override void VisitCompilationUnit(CompilationUnitSyntax node)
    {
        if (!AspNetFacts.IsCompositionRoot(Context.FilePath))
            return; // a regra não se aplica a este arquivo

        base.VisitCompilationUnit(node); // percorre os filhos -> preenche as flags abaixo

        // Pós-processamento: uma aplicação web configurada sem redirecionamento HTTPS.
        if (_sawPipeline && !_sawHttpsRedirection && _pipelineAnchor is not null)
        {
            Report(_pipelineAnchor,
                "O pipeline de requisições HTTP não chama UseHttpsRedirection(); o tráfego pode ser servido em HTTP puro. " +
                "Adicione app.UseHttpsRedirection() (e HSTS) para forçar as requisições a usar TLS.",
                semanticallyConfirmed: false);
        }
    }

    public override void VisitInvocationExpression(InvocationExpressionSyntax node)
    {
        if (node.Expression is MemberAccessExpressionSyntax member)
        {
            string method = member.Name.Identifier.Text;
            switch (method)
            {
                case "AllowAnyOrigin":
                    Report(node,
                        "O CORS está configurado com AllowAnyOrigin(), expondo a API a qualquer site. " +
                        "Restrinja as origens com WithOrigins(...) aos hosts que realmente precisam de acesso.",
                        semanticallyConfirmed: false);
                    break;

                case "UseDeveloperExceptionPage":
                    Report(node,
                        "UseDeveloperExceptionPage() expõe stack traces e nunca deveria rodar fora do ambiente de desenvolvimento. " +
                        "Proteja com env.IsDevelopment() ou use UseExceptionHandler em produção.",
                        semanticallyConfirmed: false);
                    break;

                case "UseHttpsRedirection":
                    _sawHttpsRedirection = true;
                    break;

                case "UseRouting":
                case "UseEndpoints":
                case "MapControllers":
                case "MapControllerRoute":
                    _sawPipeline = true;
                    _pipelineAnchor ??= node;
                    break;
            }
        }

        base.VisitInvocationExpression(node);
    }
}
