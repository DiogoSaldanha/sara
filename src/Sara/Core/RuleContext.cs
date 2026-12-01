using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.Text;

namespace Sara.Core;

/// <summary>
/// Tudo o que uma regra precisa para analisar um arquivo de código: sua árvore
/// sintática (AST), o modelo semântico para resolução de símbolos/tipos e um
/// coletor onde registrar os achados. Um auxiliar monta um <see cref="Finding"/>
/// a partir de um nó da árvore, para manter as regras enxutas.
/// </summary>
public sealed class RuleContext
{
    private readonly List<Finding> _sink;

    public RuleContext(SyntaxTree tree, SemanticModel semanticModel, string filePath, List<Finding> sink)
    {
        Tree = tree;
        SemanticModel = semanticModel;
        FilePath = filePath;
        _sink = sink;
    }

    public SyntaxTree Tree { get; }
    public SemanticModel SemanticModel { get; }
    public string FilePath { get; }

    /// <summary>Registra um achado ancorado em <paramref name="node"/>.</summary>
    public void Report(
        SyntaxNode node,
        string ruleId,
        string ruleTitle,
        Severity severity,
        string cwe,
        string owasp,
        string message,
        bool semanticallyConfirmed)
    {
        FileLinePositionSpan span = node.GetLocation().GetLineSpan();
        LinePosition start = span.StartLinePosition;

        string snippet = node.ToString();
        snippet = snippet.Length > 160 ? snippet[..157] + "..." : snippet;
        snippet = snippet.Replace("\r", " ").Replace("\n", " ").Trim();

        _sink.Add(new Finding
        {
            RuleId = ruleId,
            RuleTitle = ruleTitle,
            Severity = severity,
            Cwe = cwe,
            Owasp = owasp,
            FilePath = FilePath,
            Line = start.Line + 1,
            Column = start.Character + 1,
            Message = message,
            Snippet = snippet,
            SemanticallyConfirmed = semanticallyConfirmed
        });
    }
}
