using Sara.Core;
using Sara.Core.Reporting;
using Sara.Rules;

// SARA, Static Analysis for REST APIs
// Ponto de entrada da prova de conceito. Uso:
//   sara <caminho> [--format console|json|sarif] [--output <arquivo>] [--fail-on high|medium|low]
//
// <caminho> pode ser um único arquivo .cs ou um diretório (percorrido recursivamente,
// ignorando bin/ e obj/). O código de saída é 0, a menos que --fail-on esteja definido e existam achados correspondentes.

var ruleFactories = new List<Func<SaraRule>>
{
    () => new R1_SqlConcatenationInjection(),
    () => new R2_HardcodedSecret(),
    () => new R3_WeakCryptography(),
    () => new R4_InsecureConfiguration(),
    () => new R5_MissingInputValidation(),
    () => new R6_DisabledTlsValidation(),
};

var options = CliOptions.Parse(args);
if (options is null)
{
    Console.Error.WriteLine("uso: sara <caminho> [--format console|json|sarif] [--output <arquivo>] [--fail-on high|medium|low]");
    return 2;
}

List<string> files = CollectCSharpFiles(options.Path);
if (files.Count == 0)
{
    Console.Error.WriteLine($"Nenhum arquivo .cs encontrado em '{options.Path}'.");
    return 2;
}

Console.Error.WriteLine($"SARA: analisando {files.Count} arquivo(s) com {ruleFactories.Count} regras...");

var engine = new AnalysisEngine(ruleFactories);
IReadOnlyList<Finding> findings = engine.Analyze(files);

string rendered = options.Format switch
{
    OutputFormat.Json => JsonReporter.ToJson(findings),
    OutputFormat.Sarif => JsonReporter.ToSarif(findings),
    _ => RenderConsole(findings)
};

if (options.OutputPath is not null)
{
    File.WriteAllText(options.OutputPath, rendered);
    Console.Error.WriteLine($"SARA: relatório gravado em {options.OutputPath}");
}
else
{
    Console.WriteLine(rendered);
}

return ComputeExitCode(findings, options.FailOn);

static string RenderConsole(IReadOnlyList<Finding> findings)
{
    using var writer = new StringWriter();
    ConsoleReporter.Write(findings, writer);
    return writer.ToString();
}

static List<string> CollectCSharpFiles(string path)
{
    if (File.Exists(path))
        return new List<string> { path };

    if (!Directory.Exists(path))
        return new List<string>();

    return Directory
        .EnumerateFiles(path, "*.cs", SearchOption.AllDirectories)
        .Where(p => !p.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}")
                 && !p.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}"))
        .OrderBy(p => p)
        .ToList();
}

static int ComputeExitCode(IReadOnlyList<Finding> findings, Severity? failOn)
{
    if (failOn is null)
        return 0;
    return findings.Any(f => f.Severity >= failOn.Value) ? 1 : 0;
}

internal enum OutputFormat { Console, Json, Sarif }

internal sealed record CliOptions(string Path, OutputFormat Format, string? OutputPath, Severity? FailOn)
{
    public static CliOptions? Parse(string[] args)
    {
        if (args.Length == 0)
            return null;

        string? path = null;
        var format = OutputFormat.Console;
        string? output = null;
        Severity? failOn = null;

        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--format":
                    if (++i >= args.Length) return null;
                    format = args[i].ToLowerInvariant() switch
                    {
                        "json" => OutputFormat.Json,
                        "sarif" => OutputFormat.Sarif,
                        "console" => OutputFormat.Console,
                        _ => format
                    };
                    break;
                case "--output":
                    if (++i >= args.Length) return null;
                    output = args[i];
                    break;
                case "--fail-on":
                    if (++i >= args.Length) return null;
                    failOn = args[i].ToLowerInvariant() switch
                    {
                        "high" => Severity.High,
                        "medium" => Severity.Medium,
                        "low" => Severity.Low,
                        _ => null
                    };
                    break;
                default:
                    path ??= args[i];
                    break;
            }
        }

        return path is null ? null : new CliOptions(path, format, output, failOn);
    }
}
