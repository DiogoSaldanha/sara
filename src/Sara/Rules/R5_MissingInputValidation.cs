using Microsoft.CodeAnalysis.CSharp.Syntax;
using Sara.Core;
using Sara.Framework;

namespace Sara.Rules;

/// <summary>
/// R5: validação de input ausente (consciente de framework).
///
/// No ASP.NET Core, o atributo [ApiController] faz o framework validar o estado
/// do modelo automaticamente e rejeitar payloads inválidos com um 400. Um
/// controlador que recebe um modelo em uma ação POST/PUT/PATCH mas NÃO tem
/// [ApiController] pula silenciosamente essa validação automática, então a
/// entrada não verificada chega à lógica de negócio.
///
/// Esta regra é propositalmente consciente de framework: só dispara quando a
/// convenção que protegeria o endpoint está ausente. Um controlador anotado
/// corretamente não gera nenhum achado, o que mantém baixos os falsos positivos.
/// </summary>
public sealed class R5_MissingInputValidation : SaraRule
{
    public override string Id => "SARA-R5";
    public override string Title => "Ação recebe um modelo sem validação automática";
    public override Severity Severity => Severity.Medium;
    public override string Cwe => "CWE-20";
    public override string Owasp => "API3:2023-Broken Object Property Level Authorization / Input";

    private static readonly string[] MutatingVerbs = { "HttpPost", "HttpPut", "HttpPatch" };

    public override void VisitClassDeclaration(ClassDeclarationSyntax node)
    {
        if (!AspNetFacts.IsController(node) || AspNetFacts.HasApiControllerAttribute(node))
        {
            base.VisitClassDeclaration(node);
            return; // não é um controlador, ou já está protegido por [ApiController]
        }

        foreach (MethodDeclarationSyntax method in node.Members.OfType<MethodDeclarationSyntax>())
        {
            bool isMutating = AspNetFacts.HasAttribute(method.AttributeLists, MutatingVerbs);
            if (!isMutating)
                continue;

            ParameterSyntax? model = method.ParameterList.Parameters
                .FirstOrDefault(AspNetFacts.LooksLikeModelParameter);

            if (model is not null)
            {
                Report(method,
                    $"A ação '{method.Identifier.Text}' recebe o modelo '{model.Type}', mas o controlador não tem o " +
                    "atributo [ApiController], então o ModelState não é validado automaticamente. Adicione [ApiController] " +
                    "ou verifique ModelState.IsValid antes de usar a entrada.",
                    semanticallyConfirmed: false);
            }
        }

        base.VisitClassDeclaration(node);
    }
}
