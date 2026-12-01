using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace Sara.Framework;

/// <summary>
/// Auxiliares de consciência de framework. Permitem que as regras raciocinem em
/// termos de conceitos do ASP.NET (controladores, [ApiController], ações, o ponto
/// de composição) em vez de sintaxe pura. Entender as convenções do framework é o
/// que mantém baixa a taxa de falsos positivos, a mesma ideia por trás do Brakeman para Rails.
/// </summary>
public static class AspNetFacts
{
    private static readonly string[] ControllerBaseTypes = { "ControllerBase", "Controller" };

    private static readonly string[] HttpVerbAttributes =
        { "HttpGet", "HttpPost", "HttpPut", "HttpDelete", "HttpPatch" };

    /// <summary>Verdadeiro quando o arquivo é o ponto de composição da aplicação.</summary>
    public static bool IsCompositionRoot(string filePath)
    {
        string name = Path.GetFileName(filePath);
        return name.Equals("Program.cs", StringComparison.OrdinalIgnoreCase)
            || name.Equals("Startup.cs", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Verdadeiro quando a classe deriva de Controller/ControllerBase ou tem nome terminando em Controller.</summary>
    public static bool IsController(ClassDeclarationSyntax cls)
    {
        if (cls.Identifier.Text.EndsWith("Controller", StringComparison.Ordinal))
            return true;

        if (cls.BaseList is null)
            return false;

        foreach (BaseTypeSyntax baseType in cls.BaseList.Types)
        {
            string name = baseType.Type.ToString();
            if (ControllerBaseTypes.Any(b => name == b || name.EndsWith("." + b, StringComparison.Ordinal)))
                return true;
        }
        return false;
    }

    /// <summary>Verdadeiro quando a classe tem o atributo [ApiController].</summary>
    public static bool HasApiControllerAttribute(ClassDeclarationSyntax cls)
        => HasAttribute(cls.AttributeLists, "ApiController");

    /// <summary>Verdadeiro quando o método é uma ação HTTP (pública e anotada com um verbo HTTP, ou pública em um controlador).</summary>
    public static bool IsHttpAction(MethodDeclarationSyntax method)
    {
        bool isPublic = method.Modifiers.Any(m => m.IsKind(SyntaxKind.PublicKeyword));
        if (!isPublic)
            return false;

        return HasAttribute(method.AttributeLists, HttpVerbAttributes);
    }

    /// <summary>Verdadeiro quando alguma lista de atributos contém um dos nomes de atributo informados.</summary>
    public static bool HasAttribute(SyntaxList<AttributeListSyntax> attributeLists, params string[] names)
    {
        foreach (AttributeListSyntax list in attributeLists)
        {
            foreach (AttributeSyntax attr in list.Attributes)
            {
                string attrName = attr.Name.ToString();
                // Normaliza "Microsoft.AspNetCore.Mvc.ApiController" / "ApiControllerAttribute".
                string simple = attrName.Contains('.') ? attrName[(attrName.LastIndexOf('.') + 1)..] : attrName;
                if (names.Any(n => simple == n || simple == n + "Attribute"))
                    return true;
            }
        }
        return false;
    }

    /// <summary>Parâmetros que são tipos complexos (de referência) vindos do corpo/modelo da requisição.</summary>
    public static bool LooksLikeModelParameter(ParameterSyntax parameter)
    {
        if (parameter.Type is null)
            return false;

        string typeName = parameter.Type.ToString();

        // Primitivos e tipos simples comuns não são "modelos".
        string[] simple =
        {
            "string", "int", "long", "short", "byte", "bool", "double", "float",
            "decimal", "Guid", "DateTime", "DateTimeOffset", "char",
            "int?", "long?", "Guid?", "DateTime?", "bool?"
        };
        if (simple.Contains(typeName))
            return false;

        // [FromServices] / CancellationToken são infraestrutura, não entrada do usuário.
        if (typeName.Contains("CancellationToken"))
            return false;
        if (HasAttribute(parameter.AttributeLists, "FromServices"))
            return false;

        return true;
    }
}
