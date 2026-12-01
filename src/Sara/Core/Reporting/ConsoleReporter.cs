namespace Sara.Core.Reporting;

/// <summary>Renderiza os achados como um relatório de console legível e agrupado.</summary>
public static class ConsoleReporter
{
    public static void Write(IReadOnlyList<Finding> findings, TextWriter output)
    {
        if (findings.Count == 0)
        {
            output.WriteLine("SARA: nenhum achado.");
            return;
        }

        output.WriteLine();
        output.WriteLine($"SARA: {findings.Count} achado(s)");
        output.WriteLine(new string('=', 60));

        foreach (IGrouping<string, Finding> group in findings.GroupBy(f => f.FilePath))
        {
            output.WriteLine();
            output.WriteLine(group.Key);
            foreach (Finding f in group)
            {
                string confirmed = f.SemanticallyConfirmed ? "semântico" : "sintático";
                output.WriteLine($"  [{Pt(f.Severity),-6}] {f.RuleId} ({f.Cwe} | {f.Owasp})  linha {f.Line}:{f.Column}  [{confirmed}]");
                output.WriteLine($"           {f.RuleTitle}");
                output.WriteLine($"           {f.Message}");
                if (!string.IsNullOrWhiteSpace(f.Snippet))
                    output.WriteLine($"           > {f.Snippet}");
            }
        }

        output.WriteLine();
        output.WriteLine(new string('-', 60));
        foreach (IGrouping<Severity, Finding> bySeverity in findings.GroupBy(f => f.Severity).OrderByDescending(g => g.Key))
            output.WriteLine($"  {Pt(bySeverity.Key),-6}: {bySeverity.Count()}");
        output.WriteLine();
    }

    private static string Pt(Severity s) => s switch
    {
        Severity.High => "Alta",
        Severity.Medium => "Média",
        Severity.Low => "Baixa",
        _ => s.ToString()
    };
}
