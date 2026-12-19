using System.Security.Cryptography;
using System.Text;
using Dapper;
using Microsoft.Data.SqlClient;

namespace ProPHIbit.Server;

public sealed class Store(IConfiguration config, ContentCipher cipher)
{
    /// <summary>When on, nothing is masked or blocked. The log records what would have been.</summary>
    public const string LogOnly = "log_only";
    public const string LogOriginals = "log_originals", LogMasked = "log_masked_content", LogAllowed = "log_allowed";
    public const string KeepOriginals = "retain_originals_days", KeepChecks = "retain_checks_days", KeepAudit = "retain_audit_days";

    public static readonly IReadOnlyDictionary<string, int> Defaults = new Dictionary<string, int>
    {
        [LogOnly] = 0, [LogOriginals] = 1, [LogMasked] = 1, [LogAllowed] = 1,
        [KeepOriginals] = 30, [KeepChecks] = 365, [KeepAudit] = 2190
    };

    private readonly string _log = config.GetConnectionString("Log") ?? throw new InvalidOperationException("ConnectionStrings:Log is not set.");
    private readonly string _audit = config.GetConnectionString("Audit") ?? throw new InvalidOperationException("ConnectionStrings:Audit is not set.");

    public async Task CreateSchemaAsync()
    {
        await CreateDatabaseAsync(_log, "log.sql");
        await CreateDatabaseAsync(_audit, "audit.sql");
    }

    private static async Task CreateDatabaseAsync(string connectionString, string script)
    {
        var target = new SqlConnectionStringBuilder(connectionString);
        var name = target.InitialCatalog;
        target.InitialCatalog = "master";
        await using (var master = new SqlConnection(target.ConnectionString))
            await master.ExecuteAsync(
                "IF DB_ID(@name) IS NULL BEGIN DECLARE @sql nvarchar(300) = N'CREATE DATABASE ' + QUOTENAME(@name); EXEC (@sql); END",
                new { name });

        using var reader = new StreamReader(typeof(Store).Assembly.GetManifestResourceStream(script)!);
        await using var db = new SqlConnection(connectionString);
        await db.ExecuteAsync(await reader.ReadToEndAsync());
    }

    public async Task<bool> IsHealthyAsync(CancellationToken ct)
    {
        try
        {
            foreach (var connection in new[] { _log, _audit })
            {
                await using var db = new SqlConnection(connection);
                await db.ExecuteScalarAsync<int>(new CommandDefinition("SELECT 1", cancellationToken: ct));
            }
            return true;
        }
        catch (Exception ex) when (ex is SqlException or OperationCanceledException)
        {
            return false;
        }
    }

    // Users

    /// <summary>Creates a user, or replaces an existing user's token. The token itself is never stored.</summary>
    public async Task<string> AddUserAsync(string name, bool isAdmin, string actor)
    {
        var token = "pb_" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
        await AuditAsync(actor, "user_token_issued", $"user={name} admin={isAdmin}");
        await using var db = new SqlConnection(_log);
        await db.ExecuteAsync("""
            UPDATE dbo.Users SET TokenHash = @hash, IsAdmin = @isAdmin, DisabledAt = NULL WHERE Name = @name;
            IF @@ROWCOUNT = 0 INSERT dbo.Users (Name, TokenHash, IsAdmin) VALUES (@name, @hash, @isAdmin);
            """, new { name, hash = Hash(token), isAdmin });
        return token;
    }

    public async Task<bool> DisableUserAsync(string name, string actor)
    {
        await AuditAsync(actor, "user_disabled", $"user={name}");
        await using var db = new SqlConnection(_log);
        return await db.ExecuteAsync("UPDATE dbo.Users SET DisabledAt = SYSUTCDATETIME() WHERE Name = @name AND DisabledAt IS NULL", new { name }) == 1;
    }

    public async Task<User?> FindUserAsync(string token, CancellationToken ct)
    {
        await using var db = new SqlConnection(_log);
        return await db.QuerySingleOrDefaultAsync<User>(new CommandDefinition(
            "SELECT Name, IsAdmin FROM dbo.Users WHERE TokenHash = @hash AND DisabledAt IS NULL", new { hash = Hash(token) }, cancellationToken: ct));
    }

    private static byte[] Hash(string token) => SHA256.HashData(Encoding.UTF8.GetBytes(token));

    // Settings

    /// <summary>Says what is wrong with a new value, or null if it is fine.</summary>
    public static string? CheckSetting(string name, int value) =>
        !Defaults.ContainsKey(name) ? $"Unknown setting. Use one of: {string.Join(", ", Defaults.Keys)}."
        : name.EndsWith("_days") ? (value is < 1 or > 36500 ? "Use 1 to 36500 days." : null)
        : value is not (0 or 1) ? "Use 0 or 1." : null;

    public async Task<Dictionary<string, int>> GetSettingsAsync(CancellationToken ct = default)
    {
        await using var db = new SqlConnection(_log);
        var settings = new Dictionary<string, int>(Defaults);
        foreach (var (name, value) in await db.QueryAsync<(string, int)>(new CommandDefinition("SELECT Name, Value FROM dbo.Settings", cancellationToken: ct)))
            settings[name] = value;
        return settings;
    }

    public async Task SetSettingAsync(string name, int value, string actor)
    {
        var old = (await GetSettingsAsync())[name];
        await AuditAsync(actor, "setting_changed", $"{name}: {old} -> {value}");
        await using var db = new SqlConnection(_log);
        await db.ExecuteAsync("""
            UPDATE dbo.Settings SET Value = @value WHERE Name = @name;
            IF @@ROWCOUNT = 0 INSERT dbo.Settings (Name, Value) VALUES (@name, @value);
            """, new { name, value });
    }

    // Log

    public async Task SaveCheckAsync(CheckRecord check, Dictionary<string, int> settings, CancellationToken ct)
    {
        if (check.Action == "allow" && settings[LogAllowed] == 0) return;

        var request = check.Request;
        await using var db = new SqlConnection(_log);
        await db.OpenAsync(ct);
        await using var tx = await db.BeginTransactionAsync(ct);
        await db.ExecuteAsync(new CommandDefinition("""
            INSERT dbo.Checks (CheckId, UserName, Machine, SessionId, PromptId, Event, ToolName, Action, PolicyVersion, Flags, DurationMs, MaskedContent)
            VALUES (@CheckId, @UserName, @Machine, @SessionId, @PromptId, @Event, @ToolName, @Action, @PolicyVersion, @Flags, @DurationMs, @MaskedContent)
            """, new
        {
            check.CheckId, check.UserName, request.Machine, request.SessionId, request.PromptId, request.Event, request.ToolName,
            // In log-only mode Claude gets the original, so the log must not say it was masked or blocked.
            Action = (check.Action, settings[LogOnly]) switch
            {
                ("allow", _) => "allowed",
                ("mask", 1) => "would_mask", ("mask", _) => "masked",
                ("block", 1) => "would_block", ("block", _) => "blocked",
                var (other, _) => other
            },
            check.PolicyVersion,
            Flags = string.Join(' ', new[] { LogOnly, LogOriginals, LogMasked, LogAllowed }.Select(f => $"{f}={settings[f]}")),
            check.DurationMs,
            MaskedContent = settings[LogMasked] == 1 ? check.MaskedContent : null
        }, tx, cancellationToken: ct));

        await db.ExecuteAsync(new CommandDefinition(
            "INSERT dbo.Findings (CheckId, Type, StartPos, EndPos, Score) VALUES (@CheckId, @EntityType, @Start, @End, @Score)",
            check.Findings.Select(f => new { check.CheckId, f.EntityType, f.Start, f.End, f.Score }), tx, cancellationToken: ct));

        if (settings[LogOriginals] == 1)
            await db.ExecuteAsync(new CommandDefinition(
                "INSERT dbo.Originals (CheckId, Content) VALUES (@CheckId, @content)",
                new { check.CheckId, content = cipher.Encrypt(check.CheckId, request.Content!) }, tx, cancellationToken: ct));
        await tx.CommitAsync(ct);
    }

    public async Task AuditAsync(string actor, string action, string detail)
    {
        await using var db = new SqlConnection(_audit);
        await db.ExecuteAsync("INSERT dbo.Audit (Actor, Action, Detail) VALUES (@actor, @action, @detail)", new { actor, action, detail });
    }

    /// <summary>Deletes expired data. Originals always go when their check record does.</summary>
    public async Task<string> PurgeAsync(string actor, CancellationToken ct = default)
    {
        var settings = await GetSettingsAsync(ct);
        var originals = await PurgeTableAsync(_log, "dbo.Originals", settings[KeepOriginals], ct);
        var checks = await PurgeTableAsync(_log, "dbo.Checks", settings[KeepChecks], ct);
        var audit = await PurgeTableAsync(_audit, "dbo.Audit", settings[KeepAudit], ct);
        var summary = $"originals={originals} checks={checks} audit={audit}";
        await AuditAsync(actor, "retention_purge", summary);
        return summary;
    }

    // Small batches keep the purge from blocking new checks.
    private static async Task<int> PurgeTableAsync(string connection, string table, int days, CancellationToken ct)
    {
        await using var db = new SqlConnection(connection);
        int total = 0, deleted;
        do
        {
            deleted = await db.ExecuteAsync(new CommandDefinition(
                $"DELETE TOP (2000) FROM {table} WHERE At < DATEADD(day, -@days, SYSUTCDATETIME())", new { days }, cancellationToken: ct));
            total += deleted;
        } while (deleted > 0);
        return total;
    }
}
