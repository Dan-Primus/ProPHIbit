using System.Text.Json;

namespace ProPHIbit.Server;

/// <summary>Calls behind the rules page. Needs the rule manager role, which gives no access to the log.</summary>
public static class RulesSite
{
    private sealed record RulesBody(JsonElement Rules, string? BasedOn, string? Text, string? Note, bool AcceptMisses);
    private sealed record ImageBody(byte[]? Image);
    private sealed record ExampleBody(string? Text, string[]? MustMask);

    public static void MapRules(this RouteGroupBuilder signedIn)
    {
        var rules = signedIn.MapGroup("/rules").AddEndpointFilter((context, next) =>
            Site.Current(context.HttpContext).Has(SiteStore.RuleManager) ? next(context) : new(Results.StatusCode(403)));

        rules.MapGet("", async (HttpContext http, RuleStore store, CancellationToken ct) =>
        {
            var current = await store.GetCurrentAsync(ct);
            var draft = await store.GetDraftAsync(Site.Current(http).Name, ct);
            return Results.Ok(new
            {
                current = Page(current), built_in = await store.GetBuiltInAsync(current.Language, ct), versions = await store.GetVersionsAsync(ct),
                draft = draft is { } d ? JsonSerializer.Deserialize<JsonElement>(d.Json) : (JsonElement?)null, draft_based_on = draft?.BasedOn,
                examples = await store.GetExamplesAsync(ct)
            });
        });

        rules.MapGet("/versions/{version}", async (string version, RuleStore store, CancellationToken ct) =>
            await store.GetVersionAsync(version, ct) is { } old ? Results.Ok(Page(old)) : Results.NotFound(new { error = "That version doesn't exist." }));

        // A draft may be half finished, so only its shape and size are checked.
        rules.MapPost("/draft", async (RulesBody body, HttpContext http, RuleStore store, CancellationToken ct) =>
        {
            if (Read(body, await store.GetCurrentAsync(ct)) is not { } draft || body.BasedOn is not { Length: > 0 and <= 64 })
                return Invalid("The draft couldn't be saved.");
            await store.SaveDraftAsync(Site.Current(http).Name, draft, body.BasedOn, ct);
            return Results.NoContent();
        });

        rules.MapPost("/draft/discard", async (HttpContext http, RuleStore store, CancellationToken ct) =>
        {
            await store.DeleteDraftAsync(Site.Current(http).Name, ct);
            return Results.NoContent();
        });

        // The text is checked and forgotten: not logged, not stored.
        rules.MapPost("/try", async (RulesBody body, RuleStore store, CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(body.Text) || body.Text.Length > 5000) return Invalid("Enter some text, up to 5,000 characters.");
            var current = await store.GetCurrentAsync(ct);
            if (Read(body, current) is not { } draft) return Invalid("The rules are incomplete.");
            if (await store.CheckAsync(draft, current, ct) is { Count: > 0 } problems) return Invalid("Fix these first.", problems);
            return Results.Ok(new { now = await store.MaskAsync(current, body.Text, ct), draft = await store.MaskAsync(draft, body.Text, ct) });
        });

        // A trial of Presidio's black-out. Like the text above, the image is never logged or stored.
        rules.MapPost("/try-image", async (ImageBody body, PresidioClient presidio, CancellationToken ct) =>
        {
            if (body.Image is not { Length: > 0 and <= MaxImageBytes } image || !(image.AsSpan().StartsWith(Png) || image.AsSpan().StartsWith(Jpeg)))
                return Invalid("Choose a PNG or JPEG image of up to 2.5 MB.");
            try
            {
                return await presidio.BlackOutAsync(image, ct) is { } result ? Results.Ok(new { image = result }) : Invalid("Presidio couldn't read that image.");
            }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException && !ct.IsCancellationRequested)
            {
                return Results.Json(new { error = "The image checker isn't answering. It may still be starting, so try again in a minute." }, statusCode: 503);
            }
        });

        rules.MapPost("/test", async (RulesBody body, RuleStore store, CancellationToken ct) =>
        {
            var current = await store.GetCurrentAsync(ct);
            if (Read(body, current) is not { } draft) return Invalid("The rules are incomplete.");
            if (await store.CheckAsync(draft, current, ct) is { Count: > 0 } problems) return Invalid("Fix these first.", problems);
            return Results.Ok(new { changes = draft.ChangesFrom(current), report = await store.TestAsync(draft, current, ct) });
        });

        // Tested again here, so what goes live is exactly what was tested.
        rules.MapPost("/publish", async (RulesBody body, HttpContext http, RuleStore store, CancellationToken ct) =>
        {
            var current = await store.GetCurrentAsync(ct);
            if (body.BasedOn != current.Version)
                return Results.Json(new { error = Conflict }, statusCode: 409);
            if (Read(body, current) is not { } draft) return Invalid("The rules are incomplete.");
            var note = body.Note?.Trim() ?? "";
            if (note.Length is < 10 or > 400) return Invalid("Say what changed and why, in 10 to 400 characters.");
            if (await store.CheckAsync(draft, current, ct) is { Count: > 0 } problems) return Invalid("Fix these first.", problems);
            var changes = draft.ChangesFrom(current);
            if (changes.Count == 0) return Invalid("These rules are the same as the ones in force.");

            var report = await store.TestAsync(draft, current, ct);
            if (report.Draft.Missed > 0 && !body.AcceptMisses)
                return Results.Json(new { error = $"These rules miss {report.Draft.Missed} of {report.Identifiers} identifiers. Test them, then confirm that you accept this." }, statusCode: 409);

            // The note is kept for years in the audit trail, so it's masked like every other reason. The rules in force do that, not the draft.
            note = await store.MaskAsync(current, note, ct);
            if (note.Length > 600) note = note[..600];
            var version = await store.PublishAsync(draft, body.BasedOn, Site.Current(http).Name, note,
                $"changes={changes.Count} loosening={changes.Count(c => c.Loosens)} missed={report.Draft.Missed}/{report.Identifiers} false_alarms={report.Draft.FalseAlarms}/{report.Ordinary} note=\"{note}\"", ct);
            return version is null ? Results.Json(new { error = Conflict }, statusCode: 409) : Results.Ok(new { version });
        });

        rules.MapPost("/examples", async (ExampleBody body, HttpContext http, RuleStore store, CancellationToken ct) =>
        {
            var text = body.Text?.Trim() ?? "";
            var parts = (body.MustMask ?? []).Where(p => !string.IsNullOrWhiteSpace(p)).Select(p => p.Trim()).Distinct().ToArray();
            if (text.Length is 0 or > 1000) return Invalid("Enter an example of up to 1,000 characters.");
            if (parts.Length > 20 || parts.Any(p => !text.Contains(p, StringComparison.Ordinal)))
                return Invalid("Each part to mask must appear in the example exactly as written. Use up to 20.");
            return await store.AddExampleAsync(text, parts, Site.Current(http).Name, ct)
                ? Results.Ok(await store.GetExamplesAsync(ct)) : Invalid($"There are already {RuleStore.MaxExamples} examples. Remove some first.");
        });

        rules.MapPost("/examples/{id:int}/remove", async (int id, HttpContext http, RuleStore store, CancellationToken ct) =>
        {
            await store.DeleteExampleAsync(id, Site.Current(http).Name, ct);
            return Results.Ok(await store.GetExamplesAsync(ct));
        });
    }

    private const int MaxImageBytes = 2_500_000;
    private static ReadOnlySpan<byte> Png => [0x89, 0x50, 0x4E, 0x47];
    private static ReadOnlySpan<byte> Jpeg => [0xFF, 0xD8, 0xFF];
    private const string Conflict = "Someone published new rules while you were editing. Discard your draft to start from them.";

    private static Policy? Read(RulesBody body, Policy current) =>
        body.Rules.ValueKind == JsonValueKind.Object && body.Rules.GetRawText().Length <= 500_000 ? RuleStore.Read(body.Rules, current) : null;
    private static JsonElement Page(Policy policy) => JsonSerializer.SerializeToElement(policy, Policy.Json);
    private static IResult Invalid(string error, List<string>? problems = null) => Results.BadRequest(new { error, problems });
}
