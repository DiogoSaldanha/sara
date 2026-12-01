using System.Text.Json;

namespace Sara.Core.Reporting;

/// <summary>
/// Serializa os achados em um documento JSON estruturado e em SARIF 2.1.0.
/// O JSON estruturado é o que o estudo empírico (TCC 2) consome para comparar
/// muitas amostras de código em lote; o SARIF é o que sistemas de CI e IDEs entendem.
/// </summary>
public static class JsonReporter
{
    private static readonly JsonSerializerOptions Options = new() { WriteIndented = true };

    public static string ToJson(IReadOnlyList<Finding> findings)
    {
        var document = new
        {
            tool = "SARA",
            schema = "sara-findings/1.0",
            generatedAtUtc = DateTime.UtcNow.ToString("O"),
            summary = new
            {
                total = findings.Count,
                high = findings.Count(f => f.Severity == Severity.High),
                medium = findings.Count(f => f.Severity == Severity.Medium),
                low = findings.Count(f => f.Severity == Severity.Low),
                byRule = findings.GroupBy(f => f.RuleId)
                                 .ToDictionary(g => g.Key, g => g.Count())
            },
            findings = findings.Select(f => new
            {
                f.RuleId,
                f.RuleTitle,
                severity = f.Severity.ToString(),
                f.Cwe,
                f.Owasp,
                f.FilePath,
                f.Line,
                f.Column,
                f.Message,
                f.Snippet,
                f.SemanticallyConfirmed
            })
        };

        return JsonSerializer.Serialize(document, Options);
    }

    public static string ToSarif(IReadOnlyList<Finding> findings)
    {
        var rules = findings
            .GroupBy(f => f.RuleId)
            .Select(g => new
            {
                id = g.Key,
                name = g.First().RuleTitle,
                properties = new { cwe = g.First().Cwe, owasp = g.First().Owasp }
            });

        var results = findings.Select(f => new
        {
            ruleId = f.RuleId,
            level = f.Severity.ToSarifLevel(),
            message = new { text = f.Message },
            locations = new[]
            {
                new
                {
                    physicalLocation = new
                    {
                        artifactLocation = new { uri = f.FilePath },
                        region = new { startLine = f.Line, startColumn = f.Column }
                    }
                }
            }
        });

        var sarif = new
        {
            version = "2.1.0",
            schema = "https://json.schemastore.org/sarif-2.1.0.json",
            runs = new[]
            {
                new
                {
                    tool = new { driver = new { name = "SARA", informationUri = "https://example.org/sara", rules } },
                    results
                }
            }
        };

        return JsonSerializer.Serialize(sarif, Options);
    }
}
