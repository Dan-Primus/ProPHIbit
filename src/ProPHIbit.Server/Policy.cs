using System.Text.Json;
using System.Text.RegularExpressions;

namespace ProPHIbit.Server;

public sealed record PatternRule(string Type, string Regex, double Score, string[]? Context = null);

/// <summary>Detection rules, loaded from policy.json at startup.</summary>
public sealed record Policy(
    string Version,
    string Language,
    Dictionary<string, double> Types,
    PatternRule[] Patterns,
    Dictionary<string, string[]> AlwaysCatch,
    string[] AlwaysIgnore)
{
    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        RespectNullableAnnotations = true,
        RespectRequiredConstructorParameters = true
    };

    public static Policy Load(string path)
    {
        var policy = JsonSerializer.Deserialize<Policy>(File.ReadAllText(path), Json)
            ?? throw new InvalidDataException($"{path} is empty.");

        if (policy.Types.Count == 0)
            throw new InvalidDataException("The policy must list at least one type.");
        // A rule whose type has no minimum score would silently never apply.
        foreach (var type in policy.Patterns.Select(p => p.Type).Concat(policy.AlwaysCatch.Keys))
            if (!policy.Types.ContainsKey(type))
                throw new InvalidDataException($"Rule type '{type}' is missing from 'types'.");
        foreach (var pattern in policy.Patterns)
        {
            _ = new Regex(pattern.Regex);
            // Presidio compares context with single words in their base form ("admit", not "admitted").
            if (pattern.Context?.FirstOrDefault(c => c.Contains(' ')) is { } phrase)
                throw new InvalidDataException($"Context '{phrase}' is a phrase, which never matches. Put it in the pattern instead.");
        }
        return policy;
    }

    public object ToAnalyzerRequest(string text)
    {
        var patterns = Patterns.Select((p, i) => (object)new
        {
            name = $"pattern_{i}",
            supported_language = Language,
            supported_entity = p.Type,
            patterns = new[] { new { name = $"pattern_{i}", regex = p.Regex, score = p.Score } },
            context = p.Context ?? []
        });
        var lists = AlwaysCatch.Where(c => c.Value.Length > 0).Select(c => (object)new
        {
            name = $"list_{c.Key}",
            supported_language = Language,
            supported_entity = c.Key,
            deny_list = c.Value
        });
        // Our own placeholders must never count as PHI, or a masked prompt could not be resent.
        var placeholders = Types.Keys.SelectMany(t => new[] { $"<{t}>", t });
        return new
        {
            text,
            language = Language,
            score_threshold = Types.Values.Min(),
            entities = Types.Keys,
            ad_hoc_recognizers = patterns.Concat(lists),
            allow_list = AlwaysIgnore.Concat(placeholders)
        };
    }

    /// <summary>Presidio takes one minimum score for all types, so per-type scores are applied here.</summary>
    public List<Finding> Filter(IEnumerable<Finding> findings) =>
        [.. findings.Where(f => Types.TryGetValue(f.EntityType, out var min) && f.Score >= min)];
}
