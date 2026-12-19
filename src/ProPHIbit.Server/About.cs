using System.Globalization;
using System.Runtime.InteropServices;
using System.Text.Json;
using Dapper;
using Microsoft.Data.SqlClient;

namespace ProPHIbit.Server;

/// <summary>
/// The Release notes and About pages. The Dockerfile saves the commits and Presidio's package lists in the
/// "about" folder, because neither can be read from a running server. Without Docker, those parts are missing.
/// </summary>
public static class About
{
    private sealed record Commit(string Id, DateTimeOffset At, string Title, string Text);
    private sealed record Part(string Name, string? Version, IReadOnlyList<Part> Parts, bool Repeated = false);
    private sealed record Package(string Version, string[] Dependencies);
    private sealed record PythonApp(string Version, string Python, string[] Dependencies, Dictionary<string, Package> Packages);

    private static readonly string Folder = Path.Combine(AppContext.BaseDirectory, "about");
    // These can't change while the server runs.
    private static readonly Lazy<Commit[]> Commits = new(ReadCommits);
    private static readonly Lazy<Part[]> Server = new(ReadServer);
    private static readonly Lazy<Part[]> Presidio = new(() => [ReadPresidio("Presidio analyzer", "analyzer"), ReadPresidio("Presidio anonymizer", "anonymizer"),
        ReadPresidio("Presidio image redactor", "image-redactor")]);

    public static void MapAbout(this RouteGroupBuilder signedIn)
    {
        signedIn.MapGet("/release-notes", () => new { commits = Commits.Value });

        signedIn.MapGet("/about", async (IConfiguration config, CancellationToken ct) =>
        {
            await using var db = new SqlConnection(config.GetConnectionString("Database"));
            var sql = await db.QuerySingleAsync<(string Version, string Edition)>(new CommandDefinition(
                "SELECT CAST(SERVERPROPERTY('ProductVersion') AS nvarchar(128)), CAST(SERVERPROPERTY('Edition') AS nvarchar(128))", cancellationToken: ct));
            var latest = Commits.Value.FirstOrDefault();
            return new
            {
                commit = latest?.Id,
                commit_at = latest?.At,
                parts = (Part[])
                [
                    new("ProPHIbit server", latest?.Id, Server.Value),
                    .. Presidio.Value,
                    new("SQL Server", sql.Version, [new(sql.Edition, null, [])])
                ]
            };
        });
    }

    private static Commit[] ReadCommits()
    {
        var path = Path.Combine(Folder, "commits.txt");
        if (!File.Exists(path)) return [];
        return [.. File.ReadAllText(path).Split('\x1e', StringSplitOptions.RemoveEmptyEntries).Select(entry => entry.Split('\x1f')).Where(f => f.Length == 4)
            .Select(f => new Commit(f[0], DateTimeOffset.Parse(f[1], CultureInfo.InvariantCulture), f[2],
                // Credits are for the repository, not for readers.
                string.Join('\n', f[3].ReplaceLineEndings("\n").Split('\n').Where(line => !line.StartsWith("Co-Authored-By:", StringComparison.OrdinalIgnoreCase))).Trim()))];
    }

    private static Part[] ReadServer()
    {
        var parts = new List<Part> { new(".NET", Environment.Version.ToString(), []), new(RuntimeInformation.OSDescription, null, []) };
        var name = typeof(About).Assembly.GetName().Name;
        var path = Path.Combine(AppContext.BaseDirectory, $"{name}.deps.json");
        if (!File.Exists(path)) return [.. parts];

        // Each entry is "Name/1.2.3": { "dependencies": { "Other": "4.5.6" } }
        using var json = JsonDocument.Parse(File.ReadAllText(path));
        var target = json.RootElement.GetProperty("runtimeTarget").GetProperty("name").GetString()!;
        var packages = json.RootElement.GetProperty("targets").GetProperty(target).EnumerateObject().ToDictionary(
            entry => entry.Name.Split('/')[0],
            entry => new Package(entry.Name.Split('/')[1],
                entry.Value.TryGetProperty("dependencies", out var list) ? [.. list.EnumerateObject().Select(d => d.Name)] : []));
        return [.. parts, .. Build(packages[name!].Dependencies, packages)];
    }

    private static Part ReadPresidio(string name, string file)
    {
        var path = Path.Combine(Folder, $"{file}.json");
        if (!File.Exists(path)) return new(name, null, []);
        var app = JsonSerializer.Deserialize<PythonApp>(File.ReadAllText(path), Policy.Json)!;
        return new(name, app.Version, [new("Python", app.Python, []), .. Build(app.Dependencies, app.Packages)]);
    }

    /// <summary>A package used in several places is opened up only the first time, which also stops circles.</summary>
    private static List<Part> Build(IEnumerable<string> names, Dictionary<string, Package> packages, HashSet<string>? seen = null)
    {
        seen ??= [];
        var parts = new List<Part>();
        foreach (var name in names.Where(packages.ContainsKey).Order(StringComparer.OrdinalIgnoreCase))
        {
            var package = packages[name];
            var isNew = seen.Add(name);
            parts.Add(new(name, package.Version, isNew ? Build(package.Dependencies, packages, seen) : [], !isNew && package.Dependencies.Length > 0));
        }
        return parts;
    }
}
