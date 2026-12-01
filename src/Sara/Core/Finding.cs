namespace Sara.Core;

/// <summary>
/// Um único achado de vulnerabilidade produzido por uma regra. Carrega contexto
/// suficiente para ser exibido no console, serializado em JSON ou emitido como SARIF, e
/// para ser rastreado até uma fraqueza CWE e uma categoria OWASP.
/// </summary>
public sealed record Finding
{
    /// <summary>Identificador estável da regra, por exemplo "SARA-R1".</summary>
    public required string RuleId { get; init; }

    /// <summary>Título curto e legível da regra.</summary>
    public required string RuleTitle { get; init; }

    public required Severity Severity { get; init; }

    /// <summary>Identificador(es) CWE associado(s), por exemplo "CWE-89".</summary>
    public required string Cwe { get; init; }

    /// <summary>Categoria OWASP associada, por exemplo "A03:2021-Injection".</summary>
    public required string Owasp { get; init; }

    /// <summary>Caminho do arquivo, absoluto ou relativo ao projeto.</summary>
    public required string FilePath { get; init; }

    /// <summary>Número da linha (começando em 1) da construção problemática.</summary>
    public required int Line { get; init; }

    /// <summary>Número da coluna (começando em 1) da construção problemática.</summary>
    public required int Column { get; init; }

    /// <summary>Explicação de por que isso é um problema e como corrigir.</summary>
    public required string Message { get; init; }

    /// <summary>Trecho do código problemático (uma linha, aparada).</summary>
    public string? Snippet { get; init; }

    /// <summary>
    /// Verdadeiro quando a detecção foi confirmada pelo modelo semântico
    /// (resolução de símbolos/tipos). Falso indica uma correspondência puramente
    /// sintática, mais sujeita a falsos positivos.
    /// </summary>
    public bool SemanticallyConfirmed { get; init; }
}
