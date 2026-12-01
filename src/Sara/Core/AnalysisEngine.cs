using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;

namespace Sara.Core;

/// <summary>
/// Orquestra o pipeline de análise:
///   1. faz o parsing de cada arquivo .cs em uma árvore sintática (AST);
///   2. monta uma única <see cref="CSharpCompilation"/> para que o modelo semântico
///      consiga resolver símbolos e tipos entre os arquivos;
///   3. executa cada regra sobre cada arquivo, coletando os achados.
///
/// Este é o pipeline baseado em arquivos usado na prova de conceito. A ferramenta
/// completa (TCC 2) carrega o grafo real do projeto via MSBuildWorkspace; o código
/// das regras é o mesmo nos dois casos, muda apenas a forma de obter as árvores e as referências.
/// </summary>
public sealed class AnalysisEngine
{
    private readonly IReadOnlyList<Func<SaraRule>> _ruleFactories;

    public AnalysisEngine(IReadOnlyList<Func<SaraRule>> ruleFactories)
    {
        _ruleFactories = ruleFactories;
    }

    public IReadOnlyList<Finding> Analyze(IReadOnlyList<string> filePaths)
    {
        // 1. Faz o parsing de cada arquivo em uma árvore sintática, guardando o caminho para o relatório.
        var trees = new List<SyntaxTree>(filePaths.Count);
        foreach (string path in filePaths)
        {
            string source = File.ReadAllText(path);
            SyntaxTree tree = CSharpSyntaxTree.ParseText(
                source,
                new CSharpParseOptions(LanguageVersion.Latest),
                path: path);
            trees.Add(tree);
        }

        // 2. Uma compilação sobre todas as árvores, permitindo resolução de símbolos entre arquivos.
        CSharpCompilation compilation = CSharpCompilation.Create(
            assemblyName: "SaraAnalysis",
            syntaxTrees: trees,
            references: GetRuntimeReferences(),
            options: new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary));

        // 3. Executa todas as regras sobre cada arquivo.
        var findings = new List<Finding>();
        foreach (SyntaxTree tree in trees)
        {
            SemanticModel model = compilation.GetSemanticModel(tree);
            string path = tree.FilePath;
            var context = new RuleContext(tree, model, path, findings);

            foreach (Func<SaraRule> factory in _ruleFactories)
            {
                // Instância nova por arquivo: as regras podem manter estado por arquivo.
                SaraRule rule = factory();
                rule.Run(context);
            }
        }

        return findings
            .OrderBy(f => f.FilePath)
            .ThenBy(f => f.Line)
            .ThenBy(f => f.RuleId)
            .ToList();
    }

    /// <summary>
    /// Referencia os assemblies do framework em execução para que o modelo
    /// semântico consiga resolver tipos da BCL (por exemplo, System.Security.Cryptography.MD5).
    /// Tipos de pacotes NuGet externos que não são referenciados aqui ficam
    /// sem resolução, e as regras afetadas recorrem à correspondência sintática.
    /// </summary>
    private static ImmutableArray<MetadataReference> GetRuntimeReferences()
    {
        var references = ImmutableArray.CreateBuilder<MetadataReference>();

        string? trusted = AppContext.GetData("TRUSTED_PLATFORM_ASSEMBLIES") as string;
        if (!string.IsNullOrEmpty(trusted))
        {
            foreach (string path in trusted.Split(Path.PathSeparator))
            {
                if (path.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) && File.Exists(path))
                {
                    references.Add(MetadataReference.CreateFromFile(path));
                }
            }
        }
        else
        {
            // Fallback mínimo: referenciar ao menos a biblioteca principal.
            references.Add(MetadataReference.CreateFromFile(typeof(object).Assembly.Location));
        }

        return references.ToImmutable();
    }
}
