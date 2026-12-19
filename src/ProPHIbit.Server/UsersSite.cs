using System.Text.RegularExpressions;

namespace ProPHIbit.Server;

/// <summary>The Users page: website accounts and plugin tokens. Only administrators can use it, and every change is audited.</summary>
public static partial class UsersSite
{
    private const string OwnAccount = "You can't change your own account here. Ask another administrator, or use the server commands.";
    private const string BadName = "Use a name of up to 128 letters, numbers, spaces and . _ @ ' - that starts with a letter or number.";

    public static void MapUsers(this RouteGroupBuilder signedIn)
    {
        var group = signedIn.MapGroup("/users").AddEndpointFilter((context, next) =>
            Site.Current(context.HttpContext).Has(SiteStore.Administrator) ? next(context) : new(Results.StatusCode(403)));

        group.MapGet("", async (SiteStore users, CancellationToken ct) => Results.Ok(new
        {
            accounts = (await users.GetAccountsAsync(ct)).Select(a => new { a.Name, roles = a.Roles.Split(' '), a.CreatedAt, a.DisabledAt }),
            tokens = await users.GetTokenUsersAsync(ct),
            all_roles = SiteStore.AllRoles
        }));

        group.MapPost("/accounts", async (AccountBody body, HttpContext http, SiteStore users, CancellationToken ct) =>
        {
            if (ReadName(body.Name) is not { } name) return Invalid(BadName);
            if (ReadRoles(body.Roles) is not { } roles) return Invalid("Choose at least one role.");
            if (await FindAsync(users, name, ct) is { } existing)
                return Conflict(existing.DisabledAt is null ? "There is already an account with that name."
                    : "There is a disabled account with that name. Show disabled accounts, then enable it.");
            return Results.Ok(new { name, secret = await users.SaveUserAsync(name, roles, Actor(http)) });
        });

        group.MapPost("/accounts/roles", async (AccountBody body, HttpContext http, SiteStore users, CancellationToken ct) =>
        {
            if (ReadRoles(body.Roles) is not { } roles) return Invalid("Choose at least one role.");
            if (await FindAsync(users, body.Name, ct) is not { DisabledAt: null } account) return Missing();
            if (IsOwn(http, account)) return Invalid(OwnAccount);
            return await users.SetRolesAsync(account.Name, roles, Actor(http)) ? Results.NoContent() : Missing();
        });

        // Also switches a disabled account back on, with the roles it had.
        group.MapPost("/accounts/password", async (AccountBody body, HttpContext http, SiteStore users, CancellationToken ct) =>
        {
            if (await FindAsync(users, body.Name, ct) is not { } account) return Missing();
            if (IsOwn(http, account)) return Invalid(OwnAccount);
            return Results.Ok(new { name = account.Name, secret = await users.SaveUserAsync(account.Name, account.Roles.Split(' '), Actor(http)) });
        });

        group.MapPost("/accounts/disable", async (AccountBody body, HttpContext http, SiteStore users, CancellationToken ct) =>
        {
            if (await FindAsync(users, body.Name, ct) is not { DisabledAt: null } account) return Missing();
            if (IsOwn(http, account)) return Invalid(OwnAccount);
            return await users.DisableUserAsync(account.Name, Actor(http)) ? Results.NoContent() : Missing();
        });

        // Tokens that can change settings are only made on the server.
        group.MapPost("/tokens", async (TokenBody body, HttpContext http, SiteStore users, Store store, CancellationToken ct) =>
        {
            var existing = (await users.GetTokenUsersAsync(ct)).FirstOrDefault(t => Same(t.Name, body.Name));
            if (body.Replace)
            {
                if (existing is null) return Missing();
                if (existing.IsAdmin) return Invalid("This token can change settings, so it can only be replaced on the server.");
            }
            else if (existing is not null)
                return Conflict(existing.DisabledAt is null ? "There is already a token for that name. Use New token next to it instead."
                    : "There is a disabled token for that name. Show disabled tokens, then enable it.");
            if ((existing?.Name ?? ReadName(body.Name)) is not { } name) return Invalid(BadName);
            return Results.Ok(new { name, secret = await store.AddUserAsync(name, false, Actor(http)) });
        });

        group.MapPost("/tokens/disable", async (TokenBody body, HttpContext http, SiteStore users, Store store, CancellationToken ct) =>
        {
            var existing = (await users.GetTokenUsersAsync(ct)).FirstOrDefault(t => Same(t.Name, body.Name));
            if (existing is not { DisabledAt: null }) return Missing();
            return await store.DisableUserAsync(existing.Name, Actor(http)) ? Results.NoContent() : Missing();
        });
    }

    // Names go in the audit trail next to other details, so they can't contain characters such as = that would imitate them.
    [GeneratedRegex(@"\A[\p{L}\p{N}][\p{L}\p{N} ._@'-]{0,127}\z")]
    private static partial Regex NamePattern();

    private static string? ReadName(string? name) => name?.Trim() is { } trimmed && NamePattern().IsMatch(trimmed) ? trimmed : null;
    private static string[]? ReadRoles(string[]? roles) =>
        roles is { Length: > 0 } && roles.All(SiteStore.AllRoles.Contains) ? [.. SiteStore.AllRoles.Where(roles.Contains)] : null;

    private static async Task<AccountRow?> FindAsync(SiteStore users, string? name, CancellationToken ct) =>
        (await users.GetAccountsAsync(ct)).FirstOrDefault(a => Same(a.Name, name));

    // The database compares names without regard to case, so this must too.
    private static bool Same(string a, string? b) => string.Equals(a, b?.Trim(), StringComparison.OrdinalIgnoreCase);
    private static bool IsOwn(HttpContext http, AccountRow account) => Same(account.Name, Actor(http));
    private static string Actor(HttpContext http) => Site.Current(http).Name;

    private static IResult Invalid(string error) => Results.BadRequest(new { error });
    private static IResult Conflict(string error) => Results.Json(new { error }, statusCode: 409);
    private static IResult Missing() => Results.NotFound(new { error = "That name isn't in the list any more. Reload the page." });

    private sealed record AccountBody(string? Name, string[]? Roles);
    private sealed record TokenBody(string? Name, bool Replace);
}
