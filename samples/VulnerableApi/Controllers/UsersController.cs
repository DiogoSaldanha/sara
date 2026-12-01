using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;
using VulnerableApi.Models;

namespace VulnerableApi.Controllers;

// R5: este controlador NÃO é anotado com [ApiController] de propósito,
// então o estado do modelo nunca é validado automaticamente.
[Route("api/users")]
public class UsersController : ControllerBase
{
    private const string ConnectionString =
        "Server=db;Database=app;User Id=sa;Password=P@ssw0rd!Prod;"; // R2: string de conexão hardcoded

    [HttpGet("{name}")]
    public IActionResult GetByName(string name)
    {
        using var connection = new SqlConnection(ConnectionString);

        // R1: SQL montado por concatenação com entrada do usuário.
        var command = new SqlCommand("SELECT * FROM Users WHERE Name = '" + name + "'", connection);

        connection.Open();
        using var reader = command.ExecuteReader();
        var results = new List<string>();
        while (reader.Read())
            results.Add(reader.GetString(0));

        return Ok(results);
    }

    [HttpGet("search")]
    public IActionResult Search([FromQuery] string term)
    {
        using var connection = new SqlConnection(ConnectionString);

        // R1: SQL montado por interpolação de string com entrada do usuário.
        var command = new SqlCommand($"SELECT Id, Name FROM Users WHERE Name LIKE '%{term}%'", connection);

        connection.Open();
        using var reader = command.ExecuteReader();
        return Ok("executed");
    }

    // R5: a ação POST recebe um modelo, mas [ApiController] está ausente, então um payload
    // que viola as data annotations do modelo nunca é rejeitado automaticamente.
    [HttpPost]
    public IActionResult Create(CreateUserRequest request)
    {
        // Usa request.Email / request.Age diretamente, sem verificar o ModelState.
        return Ok($"created {request.Email}");
    }
}
