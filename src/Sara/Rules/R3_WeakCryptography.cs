using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Sara.Core;

namespace Sara.Rules;

/// <summary>
/// R3: criptografia fraca.
///
/// Sinaliza primitivas quebradas ou obsoletas: MD5, SHA-1, DES, TripleDES, RC2 e
/// o modo de cifra ECB. Detecta tanto quando são criadas com `new`, via fábrica
/// estática `Create()`, ou referenciadas como `CipherMode.ECB`. Quando o símbolo
/// resolve para System.Security.Cryptography, o achado é marcado como confirmado
/// semanticamente.
/// </summary>
public sealed class R3_WeakCryptography : SaraRule
{
    public override string Id => "SARA-R3";
    public override string Title => "Uso de primitiva criptográfica fraca ou obsoleta";
    public override Severity Severity => Severity.High;
    public override string Cwe => "CWE-327";
    public override string Owasp => "A02:2021-Cryptographic Failures";

    private static readonly string[] WeakTypes =
    {
        "MD5", "SHA1", "DES", "TripleDES", "RC2",
        "MD5CryptoServiceProvider", "SHA1CryptoServiceProvider",
        "DESCryptoServiceProvider", "TripleDESCryptoServiceProvider", "RC2CryptoServiceProvider",
        "SHA1Managed", "MD5Cng", "SHA1Cng"
    };

    public override void VisitObjectCreationExpression(ObjectCreationExpressionSyntax node)
    {
        string typeName = SimpleName(node.Type.ToString());
        if (WeakTypes.Contains(typeName))
            Report(node, $"'{typeName}' é criptograficamente quebrado ou obsoleto. Use SHA-256 ou superior para hash, ou AES-GCM para criptografia.",
                IsCryptoNamespace(Context.SemanticModel.GetSymbolInfo(node).Symbol));

        base.VisitObjectCreationExpression(node);
    }

    public override void VisitInvocationExpression(InvocationExpressionSyntax node)
    {
        // MD5.Create(), SHA1.Create(), DES.Create(), CryptoConfig.CreateFromName("MD5")
        if (node.Expression is MemberAccessExpressionSyntax member &&
            member.Name.Identifier.Text == "Create")
        {
            string owner = SimpleName(member.Expression.ToString());
            if (WeakTypes.Contains(owner))
                Report(node, $"'{owner}.Create()' instancia um algoritmo quebrado ou obsoleto. Prefira SHA-256 ou superior, ou AES-GCM.",
                    IsCryptoNamespace(Context.SemanticModel.GetSymbolInfo(node).Symbol));
        }

        base.VisitInvocationExpression(node);
    }

    public override void VisitMemberAccessExpression(MemberAccessExpressionSyntax node)
    {
        // CipherMode.ECB
        if (node.Name.Identifier.Text == "ECB" && SimpleName(node.Expression.ToString()) == "CipherMode")
            Report(node, "O modo de cifra ECB expõe padrões do texto claro e não deve ser usado. Use um modo autenticado, como AES-GCM.",
                semanticallyConfirmed: false);

        base.VisitMemberAccessExpression(node);
    }

    private static string SimpleName(string name)
        => name.Contains('.') ? name[(name.LastIndexOf('.') + 1)..] : name;

    private static bool IsCryptoNamespace(ISymbol? symbol)
    {
        string? ns = symbol?.ContainingNamespace?.ToDisplayString();
        return ns is not null && ns.StartsWith("System.Security.Cryptography", StringComparison.Ordinal);
    }
}
