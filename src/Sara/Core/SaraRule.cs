using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;

namespace Sara.Core;

/// <summary>
/// Classe base de toda regra de detecção. Uma regra é implementada como um
/// <see cref="CSharpSyntaxWalker"/> que percorre a AST de um arquivo e registra
/// achados através do <see cref="RuleContext"/>.
///
/// Cada regra concreta declara sua identidade (id, título, severidade) e a
/// fraqueza que mapeia (CWE) mais a categoria OWASP, de modo que o mapeamento
/// fica junto da lógica de detecção, e não em uma planilha separada.
/// </summary>
public abstract class SaraRule : CSharpSyntaxWalker
{
    public abstract string Id { get; }
    public abstract string Title { get; }
    public abstract Severity Severity { get; }
    public abstract string Cwe { get; }
    public abstract string Owasp { get; }

    protected RuleContext Context { get; private set; } = null!;

    /// <summary>Executa esta regra sobre o arquivo descrito por <paramref name="context"/>.</summary>
    public void Run(RuleContext context)
    {
        Context = context;
        Visit(context.Tree.GetRoot());
    }

    /// <summary>Atalho que preenche id/título/severidade/cwe/owasp a partir da regra.</summary>
    protected void Report(SyntaxNode node, string message, bool semanticallyConfirmed)
        => Context.Report(node, Id, Title, Severity, Cwe, Owasp, message, semanticallyConfirmed);
}
