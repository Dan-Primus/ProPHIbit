using System.Globalization;
using System.Text.Json;
using Dapper;
using Microsoft.Data.SqlClient;

namespace ProPHIbit.Server;

public sealed class RuleVersion
{
    public string Version { get; init; } = "";
    public DateTime At { get; init; }
    public string PublishedBy { get; init; } = "";
    public string Note { get; init; } = "";
}

/// <summary>A made-up text, and the parts that must be masked. With no parts, nothing in it should be.</summary>
public sealed record Example(int Id, string Text, IReadOnlyList<string> MustMask);

public sealed record Outcome(IReadOnlyList<string> Missed, IReadOnlyList<string> FalseAlarms);
public sealed record ExampleResult(int Id, string Text, Outcome Now, Outcome Draft);
public sealed record Score(int Missed, int FalseAlarms);
public sealed record TestReport(int Identifiers, int Ordinary, Score Now, Score Draft, IReadOnlyList<ExampleResult> Results);

/// <summary>Detection rules: published versions, each person's draft, and the examples that drafts are tested against.</summary>
public sealed class RuleStore(IConfiguration config, Store store, PresidioClient presidio)
{
    public const int MaxExamples = 500;

    private readonly string _database = config.GetConnectionString("Database")!;
    private sealed record Loaded(int Id, Policy Policy);
    private sealed record SeedCases(string[] Ordinary, SeedCase[] Phi);
    private sealed record SeedCase(string Text, string[] MustMask);
    private volatile Loaded? _current;
    private volatile string[]? _builtIn;

    /// <summary>The rules in force. The database is asked every time, so a publish applies to the next check on every server.</summary>
    public async Task<Policy> GetCurrentAsync(CancellationToken ct)
    {
        await using var db = new SqlConnection(_database);
        var id = await db.ExecuteScalarAsync<int>(new CommandDefinition("SELECT MAX(Id) FROM dbo.Policies", cancellationToken: ct));
        if (_current is { } held && held.Id == id) return held.Policy;

        var json = await db.QuerySingleAsync<string>(new CommandDefinition("SELECT Json FROM dbo.Policies WHERE Id = @id", new { id }, cancellationToken: ct));
        var known = await db.QueryAsync<string>(new CommandDefinition(
            "SELECT DISTINCT j.[key] FROM dbo.Policies CROSS APPLY OPENJSON(Json, '$.types') j", cancellationToken: ct));
        var policy = Parse(json) with { KnownTypes = [.. known] };
        _current = new Loaded(id, policy);
        return policy;
    }

    public async Task<string> MaskAsync(string text, CancellationToken ct) => await MaskAsync(await GetCurrentAsync(ct), text, ct);

    public async Task<string> MaskAsync(Policy policy, string text, CancellationToken ct)
    {
        var findings = await presidio.AnalyzeAsync(policy, text, ct);
        return findings.Count == 0 ? text : await presidio.MaskAsync(text, findings, ct);
    }

    /// <summary>On an empty database, starts with the rules and examples that ship with the server.</summary>
    public async Task SeedAsync(string policyPath, string casesPath)
    {
        await using var db = new SqlConnection(_database);
        if (await db.ExecuteScalarAsync<int>("SELECT COUNT(*) FROM dbo.Policies") > 0) return;
        var policy = Policy.Load(policyPath);
        var cases = JsonSerializer.Deserialize<SeedCases>(await File.ReadAllTextAsync(casesPath), Policy.Json)!;
        await db.OpenAsync();
        await using var tx = await db.BeginTransactionAsync();
        var added = await db.ExecuteAsync("""
            INSERT dbo.Policies (Version, Json, PublishedBy, Note)
            SELECT @Version, @json, 'server', 'Starting rules' WHERE NOT EXISTS (SELECT 1 FROM dbo.Policies WITH (TABLOCKX, HOLDLOCK))
            """, new { policy.Version, json = JsonSerializer.Serialize(policy, Policy.Json) }, tx);
        if (added == 1)
            await db.ExecuteAsync("INSERT dbo.Examples (Text, MustMask, AddedBy) VALUES (@Text, @MustMask, 'server')",
                cases.Ordinary.Select(t => new { Text = t, MustMask = "[]" })
                    .Concat(cases.Phi.Select(c => new { c.Text, MustMask = JsonSerializer.Serialize(c.MustMask) })), tx);
        await tx.CommitAsync();
    }

    /// <summary>Reads rules sent by the page. Returns null if they don't have the right shape.</summary>
    public static Policy? Read(JsonElement json, Policy current)
    {
        try
        {
            return json.Deserialize<Policy>(Policy.Json) is { } p
                ? p with { Version = "draft", Language = current.Language, KnownTypes = [.. current.KnownTypes.Union(p.Types.Keys)] } : null;
        }
        catch (JsonException) { return null; }
    }

    private static Policy Parse(string json) => JsonSerializer.Deserialize<Policy>(json, Policy.Json)!;

    public async Task<string[]> GetBuiltInAsync(string language, CancellationToken ct) =>
        _builtIn ??= [.. (await presidio.GetTypesAsync(language, ct)).Order()];

    /// <summary>Checks a draft. A new pattern doesn't reach Presidio until it has passed the speed test here.</summary>
    public async Task<List<string>> CheckAsync(Policy draft, Policy current, CancellationToken ct)
    {
        var problems = draft.Check(await GetBuiltInAsync(current.Language, ct));
        if (problems.Count > 0) return problems;

        // Patterns that have been in force before are allowed, so an old version can always be published again.
        await using var db = new SqlConnection(_database);
        var trusted = (await db.QueryAsync<string>(new CommandDefinition(
            "SELECT DISTINCT p.regex FROM dbo.Policies CROSS APPLY OPENJSON(Json, '$.patterns') WITH (regex nvarchar(500)) p", cancellationToken: ct))).ToHashSet();
        for (var i = 0; i < draft.Patterns.Length; i++)
            if (!trusted.Contains(draft.Patterns[i].Regex) && Policy.IsSlow(draft.Patterns[i].Regex))
                problems.Add($"Pattern {i + 1}: it could be too slow on long text. Give every repeat a limit of 100 or less, such as {{1,20}} instead of + or *, and don't put one repeat inside another.");
        if (problems.Count > 0) return problems;

        const string sample = "Sample text 123";
        try { await presidio.AnalyzeAsync(draft, sample, ct); }
        catch (HttpRequestException)
        {
            await presidio.AnalyzeAsync(current, sample, ct); // if this fails too, Presidio is down and the rules aren't to blame
            for (var i = 0; i < draft.Patterns.Length; i++)
            {
                var only = draft with { Patterns = [draft.Patterns[i]], Types = new() { [draft.Patterns[i].Type] = 0.1 }, AlwaysCatch = [], Off = null };
                try { await presidio.AnalyzeAsync(only, sample, ct); }
                catch (HttpRequestException) { problems.Add($"Pattern {i + 1}: Presidio can't use it. It may have syntax that Python doesn't support."); }
            }
            if (problems.Count == 0) problems.Add("Presidio can't use these rules.");
        }
        return problems;
    }

    public async Task<TestReport> TestAsync(Policy draft, Policy current, CancellationToken ct)
    {
        var examples = await GetExamplesAsync(ct);
        var results = new List<ExampleResult>();
        foreach (var example in examples)
            results.Add(new(example.Id, example.Text, await TryAsync(current, example, ct), await TryAsync(draft, example, ct)));
        Score Total(Func<ExampleResult, Outcome> pick) => new(results.Sum(r => pick(r).Missed.Count), results.Count(r => pick(r).FalseAlarms.Count > 0));
        return new(examples.Sum(e => e.MustMask.Count), examples.Count(e => e.MustMask.Count == 0), Total(r => r.Now), Total(r => r.Draft),
            [.. results.Where(r => r.Now.Missed.Count + r.Now.FalseAlarms.Count + r.Draft.Missed.Count + r.Draft.FalseAlarms.Count > 0)]);
    }

    private async Task<Outcome> TryAsync(Policy policy, Example example, CancellationToken ct)
    {
        var findings = await presidio.AnalyzeAsync(policy, example.Text, ct);
        if (example.MustMask.Count == 0) return new([], [.. findings.Select(f => f.EntityType).Distinct()]);
        var masked = findings.Count == 0 ? example.Text : await presidio.MaskAsync(example.Text, findings, ct);
        return new([.. example.MustMask.Where(value => masked.Contains(value, StringComparison.Ordinal))], []);
    }

    // Versions

    public async Task<IReadOnlyList<RuleVersion>> GetVersionsAsync(CancellationToken ct)
    {
        await using var db = new SqlConnection(_database);
        return (await db.QueryAsync<RuleVersion>(new CommandDefinition(
            "SELECT TOP (100) Version, At, PublishedBy, Note FROM dbo.Policies ORDER BY Id DESC", cancellationToken: ct))).AsList();
    }

    public async Task<Policy?> GetVersionAsync(string version, CancellationToken ct)
    {
        await using var db = new SqlConnection(_database);
        var json = await db.QuerySingleOrDefaultAsync<string>(new CommandDefinition(
            "SELECT Json FROM dbo.Policies WHERE Version = @version", new { version }, cancellationToken: ct));
        return json is null ? null : Parse(json);
    }

    /// <summary>Puts a draft into force. Returns null if someone else published since it was based.</summary>
    public async Task<string?> PublishAsync(Policy draft, string basedOn, string actor, string note, string auditDetail, CancellationToken ct)
    {
        await using var db = new SqlConnection(_database);
        await db.OpenAsync(ct);
        await using var tx = await db.BeginTransactionAsync(ct);
        var versions = (await db.QueryAsync<string>(new CommandDefinition(
            "SELECT Version FROM dbo.Policies WITH (TABLOCKX, HOLDLOCK) ORDER BY Id DESC", transaction: tx, cancellationToken: ct))).AsList();
        if (versions[0] != basedOn) return null;

        var day = DateTime.UtcNow.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) + ".";
        var last = versions.Where(v => v.StartsWith(day)).Select(v => int.TryParse(v[day.Length..], out var n) ? n : 0).DefaultIfEmpty().Max();
        var version = $"{day}{last + 1}";
        await db.ExecuteAsync(new CommandDefinition("INSERT dbo.Policies (Version, Json, PublishedBy, Note) VALUES (@version, @json, @actor, @note)",
            new { version, json = JsonSerializer.Serialize(draft with { Version = version }, Policy.Json), actor, note }, tx, cancellationToken: ct));
        await db.ExecuteAsync(new CommandDefinition("DELETE dbo.PolicyDrafts WHERE UserName = @actor", new { actor }, tx, cancellationToken: ct));
        await store.AuditAsync(actor, "rules_published", $"version={version} from={basedOn} {auditDetail}");
        await tx.CommitAsync(ct);
        return version;
    }

    // Drafts. Each person has their own, so two people can't overwrite each other.

    public async Task<(string Json, string BasedOn)?> GetDraftAsync(string user, CancellationToken ct)
    {
        await using var db = new SqlConnection(_database);
        return await db.QuerySingleOrDefaultAsync<(string, string)?>(new CommandDefinition(
            "SELECT Json, BasedOn FROM dbo.PolicyDrafts WHERE UserName = @user", new { user }, cancellationToken: ct));
    }

    public async Task SaveDraftAsync(string user, Policy draft, string basedOn, CancellationToken ct)
    {
        await using var db = new SqlConnection(_database);
        await db.ExecuteAsync(new CommandDefinition("""
            UPDATE dbo.PolicyDrafts SET Json = @json, BasedOn = @basedOn WHERE UserName = @user;
            IF @@ROWCOUNT = 0 INSERT dbo.PolicyDrafts (UserName, Json, BasedOn) VALUES (@user, @json, @basedOn);
            """, new { user, json = JsonSerializer.Serialize(draft, Policy.Json), basedOn }, cancellationToken: ct));
    }

    public async Task DeleteDraftAsync(string user, CancellationToken ct)
    {
        await using var db = new SqlConnection(_database);
        await db.ExecuteAsync(new CommandDefinition("DELETE dbo.PolicyDrafts WHERE UserName = @user", new { user }, cancellationToken: ct));
    }

    // Examples

    public async Task<IReadOnlyList<Example>> GetExamplesAsync(CancellationToken ct)
    {
        await using var db = new SqlConnection(_database);
        return [.. (await db.QueryAsync<(int Id, string Text, string MustMask)>(new CommandDefinition(
            "SELECT Id, Text, MustMask FROM dbo.Examples ORDER BY Id DESC", cancellationToken: ct)))
            .Select(e => new Example(e.Id, e.Text, JsonSerializer.Deserialize<string[]>(e.MustMask)!))];
    }

    public async Task<bool> AddExampleAsync(string text, string[] mustMask, string user, CancellationToken ct)
    {
        await store.AuditAsync(user, "example_added", $"must_mask={mustMask.Length}");
        await using var db = new SqlConnection(_database);
        return await db.ExecuteAsync(new CommandDefinition(
            "INSERT dbo.Examples (Text, MustMask, AddedBy) SELECT @text, @json, @user WHERE (SELECT COUNT(*) FROM dbo.Examples) < @MaxExamples",
            new { text, json = JsonSerializer.Serialize(mustMask), user, MaxExamples }, cancellationToken: ct)) == 1;
    }

    public async Task DeleteExampleAsync(int id, string user, CancellationToken ct)
    {
        await store.AuditAsync(user, "example_removed", $"example={id}");
        await using var db = new SqlConnection(_database);
        await db.ExecuteAsync(new CommandDefinition("DELETE dbo.Examples WHERE Id = @id", new { id }, cancellationToken: ct));
    }
}
