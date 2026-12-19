using System.Data;
using System.Security.Cryptography;
using System.Text;
using Dapper;
using Microsoft.Data.SqlClient;

namespace ProPHIbit.Server;

public sealed record SiteUser(string Name, string Roles, Guid Stamp)
{
    public bool Has(string role) => Roles.Split(' ').Contains(role);
    public bool CanReadLog => Has(SiteStore.Viewer) || Has(SiteStore.Investigator);
}

public sealed record LogQuery(
    DateTimeOffset? From, DateTimeOffset? To, string? User, string? Action, string? Event, string? Text,
    DateTimeOffset? BeforeAt, Guid? BeforeId);

public sealed class LogRow
{
    public Guid CheckId { get; init; }
    public DateTime At { get; init; }
    public string UserName { get; init; } = "";
    public string Event { get; init; } = "";
    public string? ToolName { get; init; }
    public string Action { get; init; } = "";
    public string? Preview { get; init; }
    public int Found { get; init; }
}

public sealed class LogDetail
{
    public Guid CheckId { get; init; }
    public DateTime At { get; init; }
    public string UserName { get; init; } = "";
    public string? Machine { get; init; }
    public string? SessionId { get; init; }
    public string Event { get; init; } = "";
    public string? ToolName { get; init; }
    public string Action { get; init; } = "";
    public string PolicyVersion { get; init; } = "";
    public int DurationMs { get; init; }
    public string? MaskedContent { get; init; }
    /// <summary>The check ran in log-only mode, so Claude got the original.</summary>
    public bool LogOnly { get; init; }
    /// <summary>When the stored original will be deleted. Null if there isn't one.</summary>
    public DateTime? OriginalExpiresAt { get; init; }
    public IReadOnlyList<FoundType> Findings { get; set; } = [];
}

public sealed record FoundType(string Type, int Count, double MinScore, double MaxScore);

public sealed class AuditRow
{
    public long Id { get; init; }
    public DateTime At { get; init; }
    public string Actor { get; init; } = "";
    public string Action { get; init; } = "";
    public string Detail { get; init; } = "";
}

/// <summary>Website accounts, and reading the log. Callers write the audit entry before returning data.</summary>
public sealed class SiteStore(IConfiguration config, ContentCipher cipher, Store store)
{
    public const string Viewer = "viewer", Investigator = "investigator", Administrator = "administrator";
    public static readonly string[] AllRoles = [Viewer, Investigator, Administrator];
    public const int PageSize = 50;

    private const int SaltSize = 16, HashSize = 32, Iterations = 600_000;
    private static readonly byte[] NoUserHash = RandomNumberGenerator.GetBytes(SaltSize + HashSize);

    private readonly string _log = config.GetConnectionString("Log")!;
    private readonly string _audit = config.GetConnectionString("Audit")!;

    // By default Dapper sends dates as datetime, which rounds to 3 ms and would skip or repeat rows between pages.
    static SiteStore()
    {
        SqlMapper.AddTypeMap(typeof(DateTime), DbType.DateTime2);
        SqlMapper.AddTypeMap(typeof(DateTime?), DbType.DateTime2);
        SqlMapper.AddTypeHandler(new UtcHandler());
    }

    private sealed class UtcHandler : SqlMapper.TypeHandler<DateTime>
    {
        public override DateTime Parse(object value) => DateTime.SpecifyKind((DateTime)value, DateTimeKind.Utc);
        public override void SetValue(IDbDataParameter parameter, DateTime value)
        {
            parameter.DbType = DbType.DateTime2;
            parameter.Value = value;
        }
    }

    // Accounts

    /// <summary>Creates an account, or replaces its password and roles. The password is generated and never stored.</summary>
    public async Task<string> SaveUserAsync(string name, IEnumerable<string> roles, string actor)
    {
        var password = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
        var roleText = string.Join(' ', roles.Distinct());
        await store.AuditAsync(actor, "site_user_saved", $"user={name} roles={roleText}");
        await using var db = new SqlConnection(_log);
        await db.ExecuteAsync("""
            UPDATE dbo.SiteUsers SET PasswordHash = @hash, Roles = @roleText, Stamp = NEWID(), DisabledAt = NULL WHERE Name = @name;
            IF @@ROWCOUNT = 0 INSERT dbo.SiteUsers (Name, PasswordHash, Roles, Stamp) VALUES (@name, @hash, @roleText, NEWID());
            """, new { name, hash = HashPassword(password, RandomNumberGenerator.GetBytes(SaltSize)), roleText });
        return password;
    }

    public async Task<bool> DisableUserAsync(string name, string actor)
    {
        await store.AuditAsync(actor, "site_user_disabled", $"user={name}");
        await using var db = new SqlConnection(_log);
        return await db.ExecuteAsync(
            "UPDATE dbo.SiteUsers SET DisabledAt = SYSUTCDATETIME(), Stamp = NEWID() WHERE Name = @name AND DisabledAt IS NULL", new { name }) == 1;
    }

    public async Task<SiteUser?> FindUserAsync(string name, CancellationToken ct)
    {
        await using var db = new SqlConnection(_log);
        return await db.QuerySingleOrDefaultAsync<SiteUser>(new CommandDefinition(
            "SELECT Name, Roles, Stamp FROM dbo.SiteUsers WHERE Name = @name AND DisabledAt IS NULL", new { name }, cancellationToken: ct));
    }

    public async Task<SiteUser?> CheckPasswordAsync(string name, string password, CancellationToken ct)
    {
        await using var db = new SqlConnection(_log);
        var stored = await db.QuerySingleOrDefaultAsync<byte[]>(new CommandDefinition(
            "SELECT PasswordHash FROM dbo.SiteUsers WHERE Name = @name AND DisabledAt IS NULL", new { name }, cancellationToken: ct));
        // Unknown names take as long as wrong passwords, so timing doesn't reveal who has an account.
        var expected = stored ?? NoUserHash;
        var matches = CryptographicOperations.FixedTimeEquals(HashPassword(password, expected[..SaltSize]), expected);
        return matches && stored is not null ? await FindUserAsync(name, ct) : null;
    }

    /// <summary>Ends every session the person has.</summary>
    public async Task EndSessionsAsync(string name)
    {
        await using var db = new SqlConnection(_log);
        await db.ExecuteAsync("UPDATE dbo.SiteUsers SET Stamp = NEWID() WHERE Name = @name", new { name });
    }

    private static byte[] HashPassword(string password, byte[] salt) =>
        [.. salt, .. Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(password), salt, Iterations, HashAlgorithmName.SHA256, HashSize)];

    // Log

    public async Task<IReadOnlyList<string>> GetLoggedUsersAsync(CancellationToken ct)
    {
        await using var db = new SqlConnection(_log);
        return (await db.QueryAsync<string>(new CommandDefinition(
            "SELECT DISTINCT UserName FROM dbo.Checks ORDER BY UserName", cancellationToken: ct))).AsList();
    }

    public async Task<IReadOnlyList<LogRow>> SearchAsync(LogQuery q, CancellationToken ct)
    {
        await using var db = new SqlConnection(_log);
        // CHARINDEX rather than LIKE, so % and _ in the search text are ordinary characters.
        return (await db.QueryAsync<LogRow>(new CommandDefinition("""
            SELECT TOP (@PageSize) c.CheckId, c.At, c.UserName, c.Event, c.ToolName, c.Action,
                SUBSTRING(c.MaskedContent, IIF(@Text IS NULL OR CHARINDEX(@Text, c.MaskedContent) <= 60, 1, CHARINDEX(@Text, c.MaskedContent) - 60), 240) AS Preview,
                (SELECT COUNT(*) FROM dbo.Findings f WHERE f.CheckId = c.CheckId) AS Found
            FROM dbo.Checks c
            WHERE (@From IS NULL OR c.At >= @From) AND (@To IS NULL OR c.At < @To)
              AND (@User IS NULL OR c.UserName = @User)
              AND (@Action IS NULL OR c.Action = @Action)
              AND (@Event IS NULL OR c.Event = @Event)
              AND (@Text IS NULL OR CHARINDEX(@Text, c.MaskedContent) > 0)
              AND (@BeforeAt IS NULL OR c.At < @BeforeAt OR (c.At = @BeforeAt AND c.CheckId < @BeforeId))
            ORDER BY c.At DESC, c.CheckId DESC
            OPTION (RECOMPILE)
            """, new
        {
            PageSize, From = q.From?.UtcDateTime, To = q.To?.UtcDateTime, q.User, q.Action, q.Event, q.Text,
            BeforeAt = q.BeforeAt?.UtcDateTime, q.BeforeId
        }, cancellationToken: ct))).AsList();
    }

    /// <summary>Checks by action for a period. Never filtered by user, so it can't be used to count one person's activity.</summary>
    public async Task<Dictionary<string, int>> CountAsync(DateTimeOffset? from, DateTimeOffset? to, CancellationToken ct)
    {
        await using var db = new SqlConnection(_log);
        var rows = await db.QueryAsync<(string Action, int Count)>(new CommandDefinition("""
            SELECT Action, COUNT(*) FROM dbo.Checks
            WHERE (@From IS NULL OR At >= @From) AND (@To IS NULL OR At < @To) GROUP BY Action OPTION (RECOMPILE)
            """, new { From = from?.UtcDateTime, To = to?.UtcDateTime }, cancellationToken: ct));
        return rows.ToDictionary(r => r.Action, r => r.Count);
    }

    public async Task<LogDetail?> GetCheckAsync(Guid id, CancellationToken ct)
    {
        var keepDays = (await store.GetSettingsAsync(ct))[Store.KeepOriginals];
        await using var db = new SqlConnection(_log);
        await using var results = await db.QueryMultipleAsync(new CommandDefinition("""
            SELECT c.CheckId, c.At, c.UserName, c.Machine, c.SessionId, c.Event, c.ToolName, c.Action, c.PolicyVersion, c.DurationMs, c.MaskedContent,
                CAST(IIF(c.Flags LIKE '%log_only=1%', 1, 0) AS bit) AS LogOnly,
                DATEADD(day, @keepDays, o.At) AS OriginalExpiresAt
            FROM dbo.Checks c LEFT JOIN dbo.Originals o ON o.CheckId = c.CheckId WHERE c.CheckId = @id;
            SELECT Type, COUNT(*) AS Count, MIN(Score) AS MinScore, MAX(Score) AS MaxScore
            FROM dbo.Findings WHERE CheckId = @id GROUP BY Type ORDER BY COUNT(*) DESC, Type;
            """, new { id, keepDays }, cancellationToken: ct));
        var check = await results.ReadSingleOrDefaultAsync<LogDetail>();
        if (check is not null) check.Findings = (await results.ReadAsync<FoundType>()).AsList();
        return check;
    }

    public async Task<string?> GetOriginalAsync(Guid id, CancellationToken ct)
    {
        await using var db = new SqlConnection(_log);
        var data = await db.QuerySingleOrDefaultAsync<byte[]>(new CommandDefinition(
            "SELECT Content FROM dbo.Originals WHERE CheckId = @id", new { id }, cancellationToken: ct));
        return data is null ? null : cipher.Decrypt(id, data);
    }

    // Audit trail

    public async Task<IReadOnlyList<AuditRow>> GetAuditAsync(DateTimeOffset? from, DateTimeOffset? to, long? beforeId, CancellationToken ct)
    {
        await using var db = new SqlConnection(_audit);
        return (await db.QueryAsync<AuditRow>(new CommandDefinition("""
            SELECT TOP (@PageSize) Id, At, Actor, Action, Detail FROM dbo.Audit
            WHERE (@From IS NULL OR At >= @From) AND (@To IS NULL OR At < @To) AND (@beforeId IS NULL OR Id < @beforeId)
            ORDER BY Id DESC OPTION (RECOMPILE)
            """, new { PageSize, From = from?.UtcDateTime, To = to?.UtcDateTime, beforeId }, cancellationToken: ct))).AsList();
    }
}
