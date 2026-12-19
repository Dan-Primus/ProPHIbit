using Dapper;
using Microsoft.Data.SqlClient;

namespace ProPHIbit.Server;

/// <summary>Creates or updates the database, its tables and its logins. Runs as its own container, so the server never holds an administrator login.</summary>
public static class DatabaseSetup
{
    public static async Task RunAsync(IConfiguration config)
    {
        string Need(string key) => config[key] is { Length: > 0 } value ? value : throw new InvalidOperationException($"{key} is not set.");

        var setup = Need("ConnectionStrings:Setup");
        var target = new SqlConnectionStringBuilder(setup);
        var name = target.InitialCatalog;
        target.InitialCatalog = "master";
        await using (var master = new SqlConnection(target.ConnectionString))
        {
            await master.ExecuteAsync("""
                IF DB_ID(@name) IS NULL
                BEGIN
                    DECLARE @sql nvarchar(300) = N'CREATE DATABASE ' + QUOTENAME(@name);
                    EXEC (@sql);
                END
                """, new { name });
            await SaveLoginAsync(master, "prophibit_app", Need("AppPassword"));
            await SaveLoginAsync(master, "prophibit_reader", Need("ReaderPassword"));
        }

        await using var db = new SqlConnection(setup);
        foreach (var script in new[] { "log.sql", "audit.sql", "purge-audit.sql", "permissions.sql" })
        {
            using var reader = new StreamReader(typeof(DatabaseSetup).Assembly.GetManifestResourceStream(script)!);
            await db.ExecuteAsync(await reader.ReadToEndAsync());
        }
    }

    // Also sets the password of an existing login, so a new one in .env takes effect. These statements don't take parameters.
    private static Task SaveLoginAsync(SqlConnection master, string login, string password) => master.ExecuteAsync("""
        DECLARE @sql nvarchar(max) = IIF(SUSER_ID(@login) IS NULL, N'CREATE', N'ALTER')
            + N' LOGIN ' + QUOTENAME(@login) + N' WITH PASSWORD = ' + QUOTENAME(@password, '''');
        EXEC (@sql);
        """, new { login, password });
}
