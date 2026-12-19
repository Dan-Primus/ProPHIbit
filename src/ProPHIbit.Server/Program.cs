using System.Diagnostics;
using ProPHIbit.Server;

const int MaxContentLength = 500_000;

var builder = WebApplication.CreateBuilder(args);

// Needs an administrator login, so compose.yaml runs it in its own container before the server starts.
if (args is ["setup-database"])
{
    await DatabaseSetup.RunAsync(builder.Configuration);
    Console.WriteLine("The database is ready.");
    return 0;
}

builder.Services.ConfigureHttpJsonOptions(o => o.SerializerOptions.PropertyNamingPolicy = Policy.Json.PropertyNamingPolicy);
builder.Services.AddHttpClient("presidio", c => c.Timeout = TimeSpan.FromSeconds(15));
builder.Services.AddSingleton<ContentCipher>();
builder.Services.AddSingleton<Store>();
builder.Services.AddSingleton<PresidioClient>();
builder.Services.AddSingleton<RuleStore>();
builder.Services.AddHostedService<RetentionJob>();
builder.Services.AddSite();
builder.WebHost.ConfigureKestrel(k => k.Limits.MaxRequestBodySize = 4 * 1024 * 1024);

var app = builder.Build();
var store = app.Services.GetRequiredService<Store>();
var rules = app.Services.GetRequiredService<RuleStore>();
await rules.SeedAsync(Path.Combine(AppContext.BaseDirectory, "policy.json"), Path.Combine(AppContext.BaseDirectory, "detection-cases.json"));

// Commands run on the server itself: add-user <name> [--admin] | disable-user <name> | set-setting <name> <value> | purge
// Website accounts: add-site-user <name> <role>... | set-site-roles <name> <role>... | disable-site-user <name>
switch (args)
{
    case ["add-user", var name, .. var rest]:
        Console.WriteLine(await store.AddUserAsync(name, rest.Contains("--admin"), "server-console"));
        return 0;
    case ["disable-user", var name]:
        var disabled = await store.DisableUserAsync(name, "server-console");
        Console.WriteLine(disabled ? "Disabled." : "No active user with that name.");
        return disabled ? 0 : 1;
    case ["add-site-user", var name, .. var roles] when name.Length <= 128 && roles.Length > 0 && roles.All(SiteStore.AllRoles.Contains):
        Console.WriteLine(await app.Services.GetRequiredService<SiteStore>().SaveUserAsync(name, roles, "server-console"));
        return 0;
    case ["add-site-user", ..]:
        Console.WriteLine($"Use: add-site-user <name> <role>...  Roles: {string.Join(", ", SiteStore.AllRoles)}");
        return 1;
    case ["set-site-roles", var name, .. var roles] when roles.Length > 0 && roles.All(SiteStore.AllRoles.Contains):
        var changed = await app.Services.GetRequiredService<SiteStore>().SetRolesAsync(name, roles, "server-console");
        Console.WriteLine(changed ? $"{name} is now: {string.Join(", ", roles)}." : "No active website user with that name.");
        return changed ? 0 : 1;
    case ["set-site-roles", ..]:
        Console.WriteLine($"Use: set-site-roles <name> <role>...  Roles: {string.Join(", ", SiteStore.AllRoles)}");
        return 1;
    case ["disable-site-user", var name]:
        var siteDisabled = await app.Services.GetRequiredService<SiteStore>().DisableUserAsync(name, "server-console");
        Console.WriteLine(siteDisabled ? "Disabled." : "No active website user with that name.");
        return siteDisabled ? 0 : 1;
    case ["set-setting", var name, var text]:
        var problem = int.TryParse(text, out var number) ? Store.CheckSetting(name, number) : "The value must be a number.";
        if (problem is null) await store.SetSettingAsync(name, number, "server-console");
        Console.WriteLine(problem ?? $"{name} is now {number}.");
        return problem is null ? 0 : 1;
    case ["purge"]:
        Console.WriteLine(await store.PurgeAsync("server-console"));
        return 0;
}

app.MapSite();

app.MapGet("/health", async (PresidioClient presidio, CancellationToken ct) =>
{
    var (database, detection) = (await store.IsHealthyAsync(ct), await presidio.IsHealthyAsync(ct));
    return Results.Json(new { database, presidio = detection }, statusCode: database && detection ? 200 : 503);
});

// No sign-in: the plugin's standard hook asks this before blocking a prompt, and it has no token to send safely.
app.MapGet("/mode", async (CancellationToken ct) => new { log_only = (await store.GetSettingsAsync(ct))[Store.LogOnly] == 1 });

var api = app.MapGroup("/v1").AddEndpointFilter(async (context, next) =>
{
    var http = context.HttpContext;
    var header = http.Request.Headers.Authorization.ToString();
    var user = header.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)
        ? await store.FindUserAsync(header["Bearer ".Length..].Trim(), http.RequestAborted)
        : null;
    if (user is null) return Results.Unauthorized();
    http.Items["user"] = user;
    return await next(context);
});

api.MapPost("/check", async (CheckRequest request, HttpContext http, PresidioClient presidio, ILogger<Program> logger) =>
{
    if (request.Event is not ("UserPromptSubmit" or "SlashCommand" or "PreToolUse" or "PostToolUse" or "Attachment" or "Media"))
        return Results.BadRequest(new { error = "Unknown event." });
    if (request.Content is null) return Results.BadRequest(new { error = "Content is required." });
    if (request.Content.Length > MaxContentLength) return Results.Json(new { error = "Content is too long to check." }, statusCode: 413);

    var user = (User)http.Items["user"]!;
    var ct = http.RequestAborted;
    var checkId = Guid.NewGuid();
    var clock = Stopwatch.StartNew();
    Dictionary<string, int>? settings = null;
    Policy? policy = null;
    CheckRecord Record(string action, string? masked, IReadOnlyList<Finding> findings) =>
        new(checkId, user.Name, request, action, policy?.Version ?? "unknown", (int)clock.ElapsedMilliseconds, masked, findings);
    // In log-only mode the answer is always "allow"; only the log says what would have happened.
    IResult Answer(string action, string? masked, List<FindingCount> counts)
    {
        var logOnly = settings![Store.LogOnly] == 1;
        return Results.Ok(new CheckResponse(checkId, logOnly ? "allow" : action, logOnly || action != "mask" ? null : masked, counts, policy!.Version, logOnly,
            !logOnly && action != "allow" && settings[Store.AllowOverride] == 1));
    }

    try
    {
        settings = await store.GetSettingsAsync(ct);
        policy = await rules.GetCurrentAsync(ct);

        // Images and documents can't be checked. The plugin sends a description, never the file.
        if (request.Event == "Media")
        {
            await store.SaveCheckAsync(Record("block", request.Content, []), settings, ct);
            return Answer("block", null, []);
        }

        // Claude only ever saw masked text, so a tool call is checked for placeholders, not PHI:
        // writing <PERSON> back to a file would destroy the real value.
        if (request.Event == "PreToolUse")
        {
            var toolAction = PlaceholderGuard.Blocks(request.ToolName, request.Content, policy.KnownTypes) ? "block" : "allow";
            await store.SaveCheckAsync(Record(toolAction, request.Content, []), settings, ct);
            return Answer(toolAction, null, []);
        }

        List<Finding> findings = string.IsNullOrWhiteSpace(request.Content) ? [] : await presidio.AnalyzeAsync(policy, request.Content, ct);
        var masked = findings.Count == 0 ? request.Content : await presidio.MaskAsync(request.Content, findings, ct);
        var action = findings.Count == 0 ? "allow" : "mask";
        // Saved before answering: if the log can't be written, the caller gets an error and must block.
        await store.SaveCheckAsync(Record(action, masked, findings), settings, ct);

        var counts = findings.GroupBy(f => f.EntityType).Select(g => new FindingCount(g.Key, g.Count())).ToList();
        return Answer(action, masked, counts);
    }
    catch (Exception ex) when (!ct.IsCancellationRequested)
    {
        logger.LogError("Check {CheckId} failed: {Type}: {Message}", checkId, ex.GetType().Name, ex.Message);
        try { await store.SaveCheckAsync(Record("error", null, []), settings ?? await store.GetSettingsAsync(ct), ct); }
        catch (Exception logError) { logger.LogError("Check {CheckId} could not be logged: {Type}", checkId, logError.GetType().Name); }
        return Results.Json(new { error = "The check could not be completed.", check_id = checkId }, statusCode: 503);
    }
});

// The plugin sends the original only after this succeeds, so nothing is overridden without a record.
api.MapPost("/override", async (OverrideRequest body, HttpContext http, CancellationToken ct) =>
    (await store.GetSettingsAsync(ct))[Store.AllowOverride] != 1 ? Results.StatusCode(403)
    : await store.OverrideAsync(body.CheckId, ((User)http.Items["user"]!).Name, ct) ? Results.NoContent() : Results.NotFound());

var admin = api.MapGroup("/admin").AddEndpointFilter(async (context, next) =>
    context.HttpContext.Items["user"] is User { IsAdmin: true } ? await next(context) : Results.StatusCode(403));

admin.MapGet("/settings", (CancellationToken ct) => store.GetSettingsAsync(ct));

admin.MapPut("/settings/{name}", async (string name, SettingValue body, HttpContext http) =>
{
    if (!Store.Defaults.ContainsKey(name)) return Results.NotFound();
    if (Store.CheckSetting(name, body.Value) is { } error) return Results.BadRequest(new { error });
    await store.SetSettingAsync(name, body.Value, ((User)http.Items["user"]!).Name);
    return Results.NoContent();
});

app.Run();
return 0;

internal sealed record SettingValue(int Value);
