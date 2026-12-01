using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Sara.Core;

namespace Sara.Rules;

/// <summary>
/// R6: validação de certificado TLS desabilitada.
///
/// Sinaliza código que aceita qualquer certificado de servidor, anulando o TLS e
/// permitindo ataques man-in-the-middle. Cobre os dois formatos comuns:
///   * um callback que recebe uma lambda que sempre retorna true, por exemplo
///     handler.ServerCertificateCustomValidationCallback = (m, c, ch, e) => true;
///   * o DangerousAcceptAnyServerCertificateValidator embutido.
/// </summary>
public sealed class R6_DisabledTlsValidation : SaraRule
{
    public override string Id => "SARA-R6";
    public override string Title => "Validação de certificado TLS desabilitada";
    public override Severity Severity => Severity.High;
    public override string Cwe => "CWE-295";
    public override string Owasp => "A02:2021-Cryptographic Failures";

    private static readonly string[] ValidationMembers =
    {
        "ServerCertificateCustomValidationCallback",
        "ServerCertificateValidationCallback",
        "RemoteCertificateValidationCallback"
    };

    public override void VisitAssignmentExpression(AssignmentExpressionSyntax node)
    {
        if (node.Left is MemberAccessExpressionSyntax target &&
            ValidationMembers.Contains(target.Name.Identifier.Text))
        {
            if (AlwaysReturnsTrue(node.Right) || MentionsDangerousValidator(node.Right))
            {
                Report(node,
                    "A validação do certificado do servidor é ignorada (o callback sempre aceita). Isso quebra o TLS e " +
                    "permite ataques man-in-the-middle. Remova essa substituição e valide os certificados corretamente.",
                    semanticallyConfirmed: false);
            }
        }

        base.VisitAssignmentExpression(node);
    }

    /// <summary>Verdadeiro para (…) => true ou (…) => { return true; }.</summary>
    private static bool AlwaysReturnsTrue(ExpressionSyntax expr)
    {
        return expr switch
        {
            LambdaExpressionSyntax lambda => LambdaBodyIsTrue(lambda),
            _ => false
        };
    }

    private static bool LambdaBodyIsTrue(LambdaExpressionSyntax lambda)
    {
        // Lambda com corpo de expressão: (...) => true
        if (lambda.ExpressionBody is LiteralExpressionSyntax lit)
            return lit.IsKind(SyntaxKind.TrueLiteralExpression);

        // Lambda com corpo de bloco cujo único comando retorna o literal true.
        if (lambda.Block is { } block)
        {
            var statements = block.Statements;
            if (statements.Count == 1 &&
                statements[0] is ReturnStatementSyntax ret &&
                ret.Expression is LiteralExpressionSyntax retLit)
            {
                return retLit.IsKind(SyntaxKind.TrueLiteralExpression);
            }
        }

        return false;
    }

    private static bool MentionsDangerousValidator(ExpressionSyntax expr)
        => expr.ToString().Contains("DangerousAcceptAnyServerCertificateValidator", StringComparison.Ordinal);
}
