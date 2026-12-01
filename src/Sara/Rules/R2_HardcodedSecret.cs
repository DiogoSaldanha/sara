using System.Text.RegularExpressions;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Sara.Core;

namespace Sara.Rules;

/// <summary>
/// R2: segredos hardcoded.
///
/// Sinaliza literais de string atribuídos a identificadores cujo nome sugere um
/// segredo (password, apiKey, token, connectionString, etc.), além de strings de
/// conexão que embutem uma senha. Uma verificação leve de tamanho/entropia evita
/// reportar placeholders óbvios e strings vazias.
/// </summary>
public sealed class R2_HardcodedSecret : SaraRule
{
    public override string Id => "SARA-R2";
    public override string Title => "Segredo hardcoded no código-fonte";
    public override Severity Severity => Severity.High;
    public override string Cwe => "CWE-798";
    public override string Owasp => "API8:2023-Security Misconfiguration";

    private static readonly Regex SensitiveName = new(
        @"(password|passwd|pwd|secret|api_?key|access_?key|client_?secret|private_?key|token|connection_?string|conn_?str)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex ConnStringWithPassword = new(
        @"(password|pwd)\s*=\s*[^;""]+", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    // Variáveis locais:  var apiKey = "....";
    public override void VisitVariableDeclarator(VariableDeclaratorSyntax node)
    {
        if (node.Initializer?.Value is LiteralExpressionSyntax literal)
            Inspect(node.Identifier.Text, literal, node);

        base.VisitVariableDeclarator(node);
    }

    // Atribuições:  this.Password = "....";
    public override void VisitAssignmentExpression(AssignmentExpressionSyntax node)
    {
        if (node.Right is LiteralExpressionSyntax literal)
        {
            string target = node.Left switch
            {
                MemberAccessExpressionSyntax m => m.Name.Identifier.Text,
                IdentifierNameSyntax i => i.Identifier.Text,
                _ => node.Left.ToString()
            };
            Inspect(target, literal, node);
        }

        base.VisitAssignmentExpression(node);
    }

    // Inicializadores de autopropriedade:  public string ApiKey { get; } = "....";
    public override void VisitPropertyDeclaration(PropertyDeclarationSyntax node)
    {
        if (node.Initializer?.Value is LiteralExpressionSyntax literal)
            Inspect(node.Identifier.Text, literal, node);

        base.VisitPropertyDeclaration(node);
    }

    private void Inspect(string identifier, LiteralExpressionSyntax literal, Microsoft.CodeAnalysis.SyntaxNode node)
    {
        if (!literal.IsKind(Microsoft.CodeAnalysis.CSharp.SyntaxKind.StringLiteralExpression))
            return;

        string value = literal.Token.ValueText;
        if (string.IsNullOrWhiteSpace(value) || value.Length < 5)
            return;

        bool nameLooksSecret = SensitiveName.IsMatch(identifier);
        bool valueIsConnStringWithPwd = ConnStringWithPassword.IsMatch(value);

        if (!nameLooksSecret && !valueIsConnStringWithPwd)
            return;

        // Ignora valores que claramente não são segredos (restos de interpolação,
        // chaves de configuração ou placeholders simbólicos óbvios).
        if (value.Contains('{') || value.StartsWith("@") || LooksLikePlaceholder(value))
            return;

        string why = valueIsConnStringWithPwd && !nameLooksSecret
            ? "A string de conexão embute uma senha no código-fonte."
            : $"O identificador '{identifier}' recebe um literal de segredo hardcoded.";

        Report(node,
            why + " Mova segredos para configuração ou variáveis de ambiente, ou um gerenciador de segredos " +
            "(por exemplo, user-secrets, Azure Key Vault), e nunca os versione no código.",
            semanticallyConfirmed: false);
    }

    private static bool LooksLikePlaceholder(string value)
    {
        string v = value.Trim().ToLowerInvariant();
        return v is "changeme" or "your_api_key_here" or "todo" or "xxxxx" or "none" or "null";
    }
}
