using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Sara.Core;

namespace Sara.Rules;

/// <summary>
/// R1: injeção de SQL por concatenação ou interpolação de strings.
///
/// Sinaliza o texto de comando SQL montado por concatenação ("+") ou interpolação
/// ($"...") de valores não constantes, o vetor clássico de injeção. O modelo
/// semântico é usado para (a) confirmar que o destino é realmente um SqlCommand
/// ou chamada de SQL bruto do EF e (b) confirmar que o texto não é uma constante
/// de compilação, pois uma string constante não carrega entrada do usuário e seria
/// um falso positivo.
/// </summary>
public sealed class R1_SqlConcatenationInjection : SaraRule
{
    public override string Id => "SARA-R1";
    public override string Title => "Injeção de SQL por concatenação ou interpolação de strings";
    public override Severity Severity => Severity.High;
    public override string Cwe => "CWE-89";
    public override string Owasp => "A03:2021-Injection";

    private static readonly string[] RawSqlMethods =
    {
        "FromSqlRaw", "ExecuteSqlRaw", "ExecuteSqlRawAsync",
        "ExecuteSqlCommand", "ExecuteSqlCommandAsync"
    };

    public override void VisitObjectCreationExpression(ObjectCreationExpressionSyntax node)
    {
        string typeName = node.Type.ToString();
        if (typeName == "SqlCommand" || typeName.EndsWith(".SqlCommand", StringComparison.Ordinal))
        {
            ExpressionSyntax? commandText = node.ArgumentList?.Arguments.FirstOrDefault()?.Expression;
            if (commandText is not null && IsNonConstantConcatenation(commandText))
            {
                bool confirmed = IsSqlCommandType(node);
                Report(node,
                    "O texto do comando SQL é montado a partir de valores não constantes concatenados ou interpolados. " +
                    "Use consultas parametrizadas (SqlParameter) em vez de montar SQL a partir de strings.",
                    confirmed);
            }
        }

        base.VisitObjectCreationExpression(node);
    }

    public override void VisitInvocationExpression(InvocationExpressionSyntax node)
    {
        if (node.Expression is MemberAccessExpressionSyntax member &&
            RawSqlMethods.Contains(member.Name.Identifier.Text))
        {
            ExpressionSyntax? sqlArg = node.ArgumentList.Arguments.FirstOrDefault()?.Expression;
            if (sqlArg is not null && IsNonConstantConcatenation(sqlArg))
            {
                Report(node,
                    $"O SQL bruto passado para {member.Name.Identifier.Text} é montado a partir de concatenação ou " +
                    "interpolação. Prefira SQL bruto parametrizado (FromSqlInterpolated com DbParameter) ou LINQ.",
                    semanticallyConfirmed: false);
            }
        }

        base.VisitInvocationExpression(node);
    }

    /// <summary>Verdadeiro para "a" + x ou $"...{x}..." cujo valor não é constante de compilação.</summary>
    private bool IsNonConstantConcatenation(ExpressionSyntax expr)
    {
        bool isConcat = expr is BinaryExpressionSyntax b && b.IsKind(SyntaxKind.AddExpression);
        bool isInterpolation = expr is InterpolatedStringExpressionSyntax interp
                               && interp.Contents.OfType<InterpolationSyntax>().Any();

        if (!isConcat && !isInterpolation)
            return false;

        // Se a expressão inteira reduz a uma constante, não há entrada em tempo de execução.
        Optional<object?> constant = Context.SemanticModel.GetConstantValue(expr);
        return !constant.HasValue;
    }

    private bool IsSqlCommandType(ObjectCreationExpressionSyntax node)
    {
        ISymbol? symbol = Context.SemanticModel.GetSymbolInfo(node).Symbol;
        string? containingType = symbol?.ContainingType?.ToDisplayString();
        return containingType is not null && containingType.EndsWith("SqlCommand", StringComparison.Ordinal);
    }
}
