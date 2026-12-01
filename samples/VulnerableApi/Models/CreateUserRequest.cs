using System.ComponentModel.DataAnnotations;

namespace VulnerableApi.Models;

/// <summary>
/// As data annotations abaixo só são aplicadas automaticamente quando o
/// controlador tem [ApiController]. O UsersController não tem, então elas são
/// efetivamente ignoradas (ver regra R5).
/// </summary>
public class CreateUserRequest
{
    [Required]
    [EmailAddress]
    public string Email { get; set; } = string.Empty;

    [Range(18, 120)]
    public int Age { get; set; }
}
