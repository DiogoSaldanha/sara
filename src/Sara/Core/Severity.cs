namespace Sara.Core;

/// <summary>
/// Nível de severidade de um achado. Espelha o tri-estado usual de SAST e mapeia
/// diretamente para o "level" do SARIF (error/warning/note).
/// </summary>
public enum Severity
{
    Low,
    Medium,
    High
}

public static class SeverityExtensions
{
    /// <summary>String de "level" do SARIF para esta severidade.</summary>
    public static string ToSarifLevel(this Severity severity) => severity switch
    {
        Severity.High => "error",
        Severity.Medium => "warning",
        _ => "note"
    };
}
