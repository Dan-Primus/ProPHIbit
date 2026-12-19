using System.Diagnostics;
using ProPHIbit.Server;

const int MaxContentLength = 500_000;

var builder = WebApplication.CreateBuilder(args);
var policyPath = builder.Configuration["PolicyPath"] ?? Path.Combine(AppContext.BaseDirectory, "policy.json");
var policy = Policy.Load(policyPath);

builder.Services.ConfigureHttpJsonOptions(o => o.SerializerOptions.PropertyNamingPolicy = Policy.Json.PropertyNamingPolicy);
builder.Services.AddHttpClient("presidio", c => c.Timeout = TimeSpan.FromSeconds(15));
builder.Services.AddSingleton(policy);
builder.Services.AddSingleton<ContentCipher>();
builder.Services.AddSingleton<Store>();
builder.Services.AddSingleton<PresidioClient>();
builder.Services.AddHostedService<RetentionJob>();
builder.Services.AddSite();
builder.WebHost.ConfigureKestrel(k => k.Limits.MaxRequestBodySize = 4 * 1024 * 1024);

var app = builder.Build();
var store = app.Services.GetRequiredService<Store>();
await store.CreateSchemaAsync();

// Commands run on the server itself: add-user <name> [--admin] | disable-user <name> | purge
// Website accounts: add-site-user <name> <role>... | disable-site-user <name>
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
    case ["disable-site-user", var name]:
        var siteDisabled = await app.Services.GetRequiredService<SiteStore>().DisableUserAsync(name, "server-console");
        Console.WriteLine(siteDisabled ? "Disabled." : "No active website user with that name.");
        return siteDisabled ? 0 : 1;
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
    if (request.Event is not ("UserPromptSubmit" or "SlashCommand" or "PreToolUse" or "PostToolUse" or "Attachment"))
        return Results.BadRequest(new { error = "Unknown event." });
    if (request.Content is null) return Results.BadRequest(new { error = "Content is required." });
    if (request.Content.Length > MaxContentLength) return Results.Json(new { error = "Content is too long to check." }, statusCode: 413);

    var user = (User)http.Items["user"]!;
    var ct = http.RequestAborted;
    var checkId = Guid.NewGuid();
    var clock = Stopwatch.StartNew();
    CheckRecord Record(string action, string? masked, IReadOnlyList<Finding> findings) =>
        new(checkId, user.Name, request, action, policy.Version, (int)clock.ElapsedMilliseconds, masked, findings);

    try
    {
        // Claude only ever saw masked text, so a tool call is checked for placeholders, not PHI:
        // writing <PERSON> back to a file would destroy the real value.
        if (request.Event == "PreToolUse")
        {
            var toolAction = PlaceholderGuard.Blocks(request.ToolName, request.Content, policy.Types.Keys) ? "block" : "allow";
            await store.SaveCheckAsync(Record(toolAction, request.Content, []), ct);
            return Results.Ok(new CheckResponse(checkId, toolAction, null, [], policy.Version));
        }

        List<Finding> findings = string.IsNullOrWhiteSpace(request.Content) ? [] : await presidio.AnalyzeAsync(request.Content, ct);
        var masked = findings.Count == 0 ? request.Content : await presidio.MaskAsync(request.Content, findings, ct);
        var action = findings.Count == 0 ? "allow" : "mask";
        // Saved before answering: if the log can't be written, the caller gets an error and must block.
        await store.SaveCheckAsync(Record(action, masked, findings), ct);

        var counts = findings.GroupBy(f => f.EntityType).Select(g => new FindingCount(g.Key, g.Count())).ToList();
        return Results.Ok(new CheckResponse(checkId, action, action == "allow" ? null : masked, counts, policy.Version));
    }
    catch (Exception ex) when (!ct.IsCancellationRequested)
    {
        logger.LogError("Check {CheckId} failed: {Type}: {Message}", checkId, ex.GetType().Name, ex.Message);
        try { await store.SaveCheckAsync(Record("error", null, []), ct); }
        catch (Exception logError) { logger.LogError("Check {CheckId} could not be logged: {Type}", checkId, logError.GetType().Name); }
        return Results.Json(new { error = "The check could not be completed.", check_id = checkId }, statusCode: 503);
    }
});

var admin = api.MapGroup("/admin").AddEndpointFilter(async (context, next) =>
    context.HttpContext.Items["user"] is User { IsAdmin: true } ? await next(context) : Results.StatusCode(403));

admin.MapGet("/settings", (CancellationToken ct) => store.GetSettingsAsync(ct));

admin.MapPut("/settings/{name}", async (string name, SettingValue body, HttpContext http) =>
{
    if (!Store.Defaults.ContainsKey(name)) return Results.NotFound();
    var isDays = name.EndsWith("_days");
    if (isDays ? body.Value is < 1 or > 36500 : body.Value is not (0 or 1))
        return Results.BadRequest(new { error = isDays ? "Use 1 to 36500 days." : "Use 0 or 1." });
    await store.SetSettingAsync(name, body.Value, ((User)http.Items["user"]!).Name);
    return Results.NoContent();
});

app.Run();
return 0;

internal sealed record SettingValue(int Value);
