using System.Globalization;
using System.Security.Claims;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;

namespace ProPHIbit.Server;

/// <summary>The website: static pages in wwwroot, and the /site calls they make.</summary>
public static class Site
{
    private const string Scheme = CookieAuthenticationDefaults.AuthenticationScheme;
    private const string SignInLimit = "sign-in";
    private static readonly TimeSpan IdleLimit = TimeSpan.FromMinutes(30), SessionLimit = TimeSpan.FromHours(8);
    private static readonly string[] Actions = ["allowed", "masked", "blocked", "would_mask", "would_block", "overridden", "error"];
    private static readonly string[] Events = ["UserPromptSubmit", "SlashCommand", "PreToolUse", "PostToolUse", "Attachment", "Media"];

    public static void AddSite(this IServiceCollection services)
    {
        services.AddSingleton<SiteStore>();
        services.AddAuthentication(Scheme).AddCookie(Scheme, o =>
        {
            o.Cookie.Name = "prophibit";
            o.Cookie.HttpOnly = true;
            o.Cookie.SameSite = SameSiteMode.Strict;
            o.Cookie.SecurePolicy = CookieSecurePolicy.SameAsRequest; // the lab has no HTTPS
            o.ExpireTimeSpan = IdleLimit;
            o.SlidingExpiration = true;
        });
        services.AddRateLimiter(o =>
        {
            o.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            o.AddPolicy(SignInLimit, http => RateLimitPartition.GetFixedWindowLimiter(
                http.Connection.RemoteIpAddress?.ToString() ?? "", _ => new() { PermitLimit = 10, Window = TimeSpan.FromMinutes(1) }));
        });
    }

    public static void MapSite(this WebApplication app)
    {
        app.Use(async (http, next) =>
        {
            var headers = http.Response.Headers;
            headers.ContentSecurityPolicy = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'";
            headers.XContentTypeOptions = "nosniff";
            headers["Referrer-Policy"] = "no-referrer";
            headers.CacheControl = http.Request.Path.StartsWithSegments("/site") ? "no-store" : "no-cache";
            await next();
        });
        app.UseDefaultFiles();
        app.UseStaticFiles();
        app.UseRateLimiter();

        var site = app.MapGroup("/site").AddEndpointFilter(async (context, next) =>
        {
            var http = context.HttpContext;
            // Another site can't add this header without a CORS permission we never give. SameSite alone
            // isn't enough in the lab, because every port on localhost counts as the same site.
            if (!http.Request.Headers.ContainsKey("X-ProPHIbit")) return Results.StatusCode(400);
            try
            {
                return await next(context);
            }
            catch (Exception ex) when (!http.RequestAborted.IsCancellationRequested)
            {
                // Type only: SQL errors can quote the data.
                http.RequestServices.GetRequiredService<ILogger<SiteStore>>()
                    .LogError("{Method} {Route} failed: {Type}", http.Request.Method, http.GetEndpoint()?.DisplayName, ex.GetType().Name);
                return Results.Json(new { error = "That didn't work, so nothing was shown. Check that the ProPHIbit server and its database are running." }, statusCode: 503);
            }
        });

        site.MapPost("/sign-in", async (SignInRequest body, HttpContext http, SiteStore users, Store store) =>
        {
            if (body.Name is not { Length: > 0 and <= 128 } || body.Password is not { Length: > 0 and <= 200 })
                return Results.Unauthorized();
            var user = await users.CheckPasswordAsync(body.Name, body.Password, http.RequestAborted);
            if (user is null)
            {
                // An unknown name isn't recorded: people sometimes type a password in the name box.
                var known = await users.FindUserAsync(body.Name, http.RequestAborted);
                await store.AuditAsync(known?.Name ?? "unknown", "sign_in_failed", "");
                return Results.Unauthorized();
            }
            await store.AuditAsync(user.Name, "signed_in", "");
            Claim[] claims = [new(ClaimTypes.Name, user.Name), new("stamp", user.Stamp.ToString()),
                new("started", DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture))];
            await http.SignInAsync(Scheme, new ClaimsPrincipal(new ClaimsIdentity(claims, Scheme)));
            return Results.Ok(Describe(user));
        }).RequireRateLimiting(SignInLimit);

        var signedIn = site.MapGroup("").AddEndpointFilter(async (context, next) =>
        {
            var http = context.HttpContext;
            var user = await GetUserAsync(http);
            if (user is null) return Results.Unauthorized();
            http.Items["site-user"] = user;
            return await next(context);
        });

        signedIn.MapGet("/me", (HttpContext http) => Describe(Current(http)));

        signedIn.MapPost("/sign-out", async (HttpContext http, SiteStore users, Store store) =>
        {
            var name = Current(http).Name;
            await users.EndSessionsAsync(name);
            await http.SignOutAsync(Scheme);
            await store.AuditAsync(name, "signed_out", "");
            return Results.NoContent();
        });

        var log = signedIn.MapGroup("/log").AddEndpointFilter((context, next) =>
            Current(context.HttpContext).CanReadLog ? next(context) : new(Results.StatusCode(403)));

        log.MapGet("/users", (SiteStore reader, CancellationToken ct) => reader.GetLoggedUsersAsync(ct));
        log.MapGet("/machines", (SiteStore reader, CancellationToken ct) => reader.GetLoggedMachinesAsync(ct));

        // Search text and reasons can hold PHI, and the audit trail is kept for years, so they are masked first.
        log.MapPost("/search", async (LogQuery body, HttpContext http, SiteStore reader, Store store, RuleStore rules) =>
        {
            var query = body with { Text = Clean(body.Text), User = Clean(body.User), Machine = Clean(body.Machine), Action = Clean(body.Action), Event = Clean(body.Event) };
            if (query.Text?.Length > 200 || query.User?.Length > 128 || query.Machine?.Length > 128
                || (query.Action is not null && !Actions.Contains(query.Action))
                || (query.Event is not null && !Events.Contains(query.Event))
                || (query.BeforeAt is null) != (query.BeforeId is null))
                return Results.BadRequest(new { error = "That search isn't valid." });

            var ct = http.RequestAborted;
            var rows = await reader.SearchAsync(query, ct);
            var counts = await reader.CountAsync(query.From, query.To, ct);
            var parts = new List<string> { $"{rows.Count} shown", Period(query.From, query.To) };
            if (query.BeforeAt is { } before) parts.Add($"older than {Time(before)}");
            if (query.User is not null) parts.Add($"user={query.User}");
            if (query.Machine is not null) parts.Add($"computer={query.Machine}");
            if (query.Action is not null) parts.Add($"action={query.Action}");
            if (query.Event is not null) parts.Add($"source={query.Event}");
            if (query.Text is not null) parts.Add($"text=\"{await rules.MaskAsync(query.Text, ct)}\"");
            await store.AuditAsync(Current(http).Name, "log_searched", Fit(string.Join(", ", parts)));
            return Results.Ok(new { rows, counts, has_more = rows.Count == SiteStore.PageSize });
        });

        signedIn.MapPost("/dashboard", async (DashboardQuery body, HttpContext http, SiteStore reader, Store store, PresidioClient presidio, RuleStore rules) =>
        {
            var viewer = Current(http);
            var user = Clean(body.User);
            // Counts for one person can be read as monitoring staff, so they need the Investigator role.
            if (!viewer.CanReadLog || (user is not null && !viewer.Has(SiteStore.Investigator))) return Results.StatusCode(403);
            if (body.Edges is not { Length: >= 2 and <= 100 } edges || user?.Length > 128 || edges.Zip(edges.Skip(1)).Any(p => p.First >= p.Second))
                return Results.BadRequest(new { error = "That period isn't valid." });

            var ct = http.RequestAborted;
            var policy = await rules.GetCurrentAsync(ct);
            var data = await reader.GetDashboardAsync(edges, user, policy, ct);
            var logOnly = (await store.GetSettingsAsync(ct))[Store.LogOnly] == 1;
            var detecting = await presidio.IsHealthyAsync(ct);
            await store.AuditAsync(viewer.Name, "dashboard_viewed", Period(edges[0], edges[^1]) + (user is null ? "" : $", user={user}"));
            return Results.Ok(new { data, cutoffs = policy.Types, log_only = logOnly, detecting });
        });

        log.MapGet("/checks/{id:guid}", async (Guid id, HttpContext http, SiteStore reader, Store store) =>
        {
            var check = await reader.GetCheckAsync(id, http.RequestAborted);
            if (check is null) return Results.NotFound(new { error = "That check is no longer in the log." });
            await store.AuditAsync(Current(http).Name, "record_opened", $"check={id} user={check.UserName}");
            return Results.Ok(check);
        });

        log.MapPost("/checks/{id:guid}/reveal", async (Guid id, RevealRequest body, HttpContext http, SiteStore reader, Store store, RuleStore rules) =>
        {
            var user = Current(http);
            if (!user.Has(SiteStore.Investigator)) return Results.StatusCode(403);
            var reason = Clean(body.Reason);
            if (reason is not { Length: >= 10 and <= 500 }) return Results.BadRequest(new { error = "Give a reason of 10 to 500 characters." });

            var ct = http.RequestAborted;
            var original = await reader.GetOriginalAsync(id, ct);
            if (original is null) return Results.NotFound(new { error = "The original has been deleted or was never stored." });
            await store.AuditAsync(user.Name, "original_revealed", Fit($"check={id} reason=\"{await rules.MaskAsync(reason, ct)}\""));
            return Results.Ok(new { content = original });
        });

        signedIn.MapPost("/audit", async (AuditQuery body, HttpContext http, SiteStore reader, Store store) =>
        {
            var user = Current(http);
            if (!user.Has(SiteStore.Administrator)) return Results.StatusCode(403);
            var rows = await reader.GetAuditAsync(body.From, body.To, body.BeforeId, http.RequestAborted);
            await store.AuditAsync(user.Name, "audit_viewed", $"{rows.Count} shown, {Period(body.From, body.To)}");
            return Results.Ok(new { rows, has_more = rows.Count == SiteStore.PageSize });
        });

        signedIn.MapRules();
        signedIn.MapUsers();
        signedIn.MapAbout();
    }

    // The database is checked on every call, so disabling someone or changing their roles works at once.
    private static async Task<SiteUser?> GetUserAsync(HttpContext http)
    {
        var principal = (await http.AuthenticateAsync(Scheme)).Principal;
        if (principal?.Identity?.Name is not { } name
            || !long.TryParse(principal.FindFirstValue("started"), CultureInfo.InvariantCulture, out var started)
            || DateTimeOffset.UtcNow - DateTimeOffset.FromUnixTimeSeconds(started) > SessionLimit) return null;
        var user = await http.RequestServices.GetRequiredService<SiteStore>().FindUserAsync(name, http.RequestAborted);
        return user?.Stamp.ToString() == principal.FindFirstValue("stamp") ? user : null;
    }

    internal static SiteUser Current(HttpContext http) => (SiteUser)http.Items["site-user"]!;
    private static object Describe(SiteUser user) => new
    {
        user.Name, roles = user.Roles.Split(' '), can_read_log = user.CanReadLog,
        can_reveal = user.Has(SiteStore.Investigator), can_read_audit = user.Has(SiteStore.Administrator), can_manage_users = user.Has(SiteStore.Administrator),
        can_edit_rules = user.Has(SiteStore.RuleManager)
    };
    private static string? Clean(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();
    private static string Fit(string detail) => detail.Length <= 2000 ? detail : detail[..2000];
    private static string Time(DateTimeOffset at) => at.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss'Z'", CultureInfo.InvariantCulture);
    private static string Period(DateTimeOffset? from, DateTimeOffset? to) =>
        $"{(from is { } f ? Time(f) : "start")} to {(to is { } t ? Time(t) : "now")}";

    private sealed record SignInRequest(string? Name, string? Password);
    private sealed record DashboardQuery(DateTimeOffset[]? Edges, string? User);
    private sealed record RevealRequest(string? Reason);
    private sealed record AuditQuery(DateTimeOffset? From, DateTimeOffset? To, long? BeforeId);
}
