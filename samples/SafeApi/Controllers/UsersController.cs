using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Configuration;

namespace SafeApi.Controllers;

// Seguro: [ApiController] faz a validação automática do estado do modelo.
[ApiController]
[Route("api/users")]
public class UsersController : ControllerBase
{
    private readonly string _connectionString;

    public UsersController(IConfiguration configuration)
    {
        // Seguro: o segredo vem da configuração, não está hardcoded.
        _connectionString = configuration.GetConnectionString("AppDb")!;
    }

    [HttpGet("{name}")]
    public IActionResult GetByName(string name)
    {
        using var connection = new SqlConnection(_connectionString);

        // Seguro: consulta parametrizada, sem concatenação de strings no SQL.
        var command = new SqlCommand("SELECT Id, Name FROM Users WHERE Name = @name", connection);
        command.Parameters.Add(new SqlParameter("@name", name));

        connection.Open();
        using var reader = command.ExecuteReader();
        return Ok("executed");
    }
}
