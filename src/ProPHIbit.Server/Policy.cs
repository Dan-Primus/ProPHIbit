using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace ProPHIbit.Server;

public sealed record PatternRule(string Type, string Regex, double Score, string[]? Context = null, string? Note = null);

public sealed record RuleChange(string Text, bool Loosens);

/// <summary>One version of the detection rules.</summary>
public sealed partial record Policy(
    string Version,
    string Language,
    Dictionary<string, double> Types,
    PatternRule[] Patterns,
    Dictionary<string, string[]> AlwaysCatch,
    string[] AlwaysIgnore,
    string[]? Off = null)
{
    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        RespectNullableAnnotations = true,
        RespectRequiredConstructorParameters = true
    };

    // What Presidio does when a context word is nearby.
    private const double ContextBoost = 0.35, MinWithContext = 0.4;
    private const RegexOptions PresidioOptions = RegexOptions.IgnoreCase | RegexOptions.Multiline | RegexOptions.Singleline;

    /// <summary>Types in any published version. Their placeholders can still be in a conversation after a type is switched off.</summary>
    [JsonIgnore] public IReadOnlyCollection<string> KnownTypes { get => [.. (field ?? Types.Keys).Union([FhirFinder.Attachment])]; init; }

    [JsonIgnore] public IReadOnlyList<string> ActiveTypes => [.. Types.Keys.Except(Off ?? [])];

    [GeneratedRegex("^[A-Z][A-Z0-9]*(_[A-Z0-9]+)*$")]
    private static partial Regex TypeName();

    public static Policy Load(string path)
    {
        var policy = JsonSerializer.Deserialize<Policy>(File.ReadAllText(path), Json)
            ?? throw new InvalidDataException($"{path} is empty.");
        return policy.Check() is { Count: > 0 } problems ? throw new InvalidDataException(string.Join(" ", problems)) : policy;
    }

    /// <summary>Everything wrong with these rules, in words for the person editing them.</summary>
    /// <param name="builtIn">Types Presidio finds by itself, if known.</param>
    public List<string> Check(IReadOnlyCollection<string>? builtIn = null)
    {
        if (Patterns.Any(p => p is null || p.Context?.Any(c => c is null) == true)
            || AlwaysCatch.Values.Any(v => v is null || v.Any(w => w is null)) || AlwaysIgnore.Any(w => w is null) || Off?.Any(t => t is null) == true)
            return ["The rules are incomplete."];
        if (Types.Count > 100 || Patterns.Length > 100 || AlwaysIgnore.Length > 2000 || AlwaysCatch.Values.Sum(v => v.Length) > 2000)
            return ["That's too many rules. The limits are 100 types, 100 patterns, and 2,000 words in each kind of list."];

        var problems = new List<string>();
        if (ActiveTypes.Count == 0) problems.Add("Switch on at least one type.");
        foreach (var (type, cutoff) in Types)
        {
            if (type.Length > 40 || !TypeName().IsMatch(type)) problems.Add($"{Short(type)}: use capital letters, digits and single underscores, such as MEMBER_ID.");
            if (cutoff is not (>= 0.05 and <= 1)) problems.Add($"{Short(type)}: the cutoff must be from 0.05 to 1.");
        }
        foreach (var type in Patterns.Select(p => p.Type).Concat(AlwaysCatch.Keys).Concat(Off ?? []).Distinct())
            if (!Types.ContainsKey(type)) problems.Add($"{Short(type)} is used by a rule but isn't in the list of types.");
        if (builtIn is not null)
            foreach (var type in ActiveTypes.Where(t => !builtIn.Contains(t) && Patterns.All(p => p.Type != t) && AlwaysCatch.GetValueOrDefault(t) is not { Length: > 0 }))
                problems.Add($"{Short(type)} has no pattern or word list, so it would never find anything.");

        for (var i = 0; i < Patterns.Length; i++)
            if (CheckPattern(Patterns[i]) is { } problem) problems.Add($"Pattern {i + 1}: {problem}");

        foreach (var word in AlwaysIgnore.Concat(AlwaysCatch.Values.SelectMany(v => v)))
            if (string.IsNullOrWhiteSpace(word) || word != word.Trim() || word.Length > 100) problems.Add($"Word list: \"{Short(word)}\" is blank, has spaces at its ends, or is over 100 characters.");
        foreach (var word in AlwaysIgnore.Intersect(AlwaysCatch.Values.SelectMany(v => v)))
            problems.Add($"\"{Short(word)}\" can't be both always caught and always ignored.");
        return problems;
    }

    private string? CheckPattern(PatternRule rule)
    {
        if (rule.Regex.Length is 0 or > 500) return "the pattern must be 1 to 500 characters.";
        if (rule.Note?.Length > 200) return "the description must be 200 characters or fewer.";
        if (rule.Score is not (>= 0.01 and <= 1)) return "the score must be from 0.01 to 1.";
        try
        {
            if (new Regex(rule.Regex, PresidioOptions, TimeSpan.FromMilliseconds(200)).IsMatch("")) return "the pattern can match nothing at all, so it would fire everywhere.";
        }
        catch (ArgumentException ex) { return $"the pattern isn't valid. {ex.Message}"; }

        // Presidio compares context with single words in their base form ("admit", not "admitted").
        var context = rule.Context ?? [];
        if (context.Length > 50 || context.Any(c => c.Length is 0 or > 50)) return "use up to 50 nearby words of 1 to 50 characters.";
        if (context.FirstOrDefault(c => c.Any(char.IsWhiteSpace)) is { } phrase)
            return $"nearby words must be single words. \"{phrase}\" would never match, so put it in the pattern instead.";
        var best = context.Length == 0 ? rule.Score : Math.Max(rule.Score + ContextBoost, MinWithContext);
        if (Types.TryGetValue(rule.Type, out var cutoff) && Math.Round(best, 3) < cutoff)
            return $"it could never reach the {rule.Type} cutoff of {cutoff:0.00}. Its best score is {best:0.00}.";
        return null;
    }

    // Skips escaped characters and [sets], then finds repeats.
    [GeneratedRegex(@"\\.|\[\^?\]?(?:\\.|[^\]\\])*\]|(?<open>[+*]|\{\d+,\})|\{(?:\d+,)?(?<max>\d+)\}", RegexOptions.Singleline)]
    private static partial Regex Repeats();

    /// <summary>
    /// One slow pattern would hold up every user's checks, so a new one is judged here before Presidio sees it.
    /// Repeats need a limit, because an open-ended one can take time that grows with the square of the text's length.
    /// The rest is a timed try on awkward text, which finds the common kinds of slow pattern but not every kind.
    /// </summary>
    public static bool IsSlow(string pattern)
    {
        if (Repeats().Matches(pattern).Any(m => m.Groups["open"].Success
            || (m.Groups["max"].Success && (!int.TryParse(m.Groups["max"].ValueSpan, out var max) || max > 100)))) return true;

        var regex = new Regex(pattern, PresidioOptions, TimeSpan.FromMilliseconds(200));
        var characters = "1a -".Concat(pattern.Where(c => !"\\()[]{}?*+|^$".Contains(c))).Distinct().Take(12).ToArray();
        try
        {
            foreach (var first in characters)
                foreach (var second in characters)
                {
                    var text = string.Concat(Enumerable.Repeat($"{first}{second}", 10_000)) + "!";
                    _ = regex.Count(text);
                    // Engines give up early if a character the pattern needs is nowhere in the text, so also put them all at the end.
                    _ = regex.Count(text + string.Concat(characters));
                }
            return false;
        }
        catch (RegexMatchTimeoutException) { return true; }
    }

    /// <summary>What is different from an earlier version, and whether it lets more through.</summary>
    public List<RuleChange> ChangesFrom(Policy old)
    {
        var changes = new List<RuleChange>();
        foreach (var type in old.ActiveTypes.Except(ActiveTypes)) changes.Add(new($"Stop looking for {type}", true));
        foreach (var type in ActiveTypes.Except(old.ActiveTypes)) changes.Add(new($"Start looking for {type}, cutoff {Types[type]:0.00}", false));
        foreach (var type in ActiveTypes.Intersect(old.ActiveTypes).Where(t => Types[t] != old.Types[t]))
            changes.Add(new($"{type} cutoff from {old.Types[type]:0.00} to {Types[type]:0.00}", Types[type] > old.Types[type]));
        // These have no effect on checks, but an edit shouldn't vanish without a word.
        foreach (var type in Types.Keys.Except(ActiveTypes).Except(old.ActiveTypes).Where(t => !old.Types.TryGetValue(t, out var was) || was != Types[t]))
            changes.Add(new($"{type} saved, but switched off", false));
        foreach (var type in old.Types.Keys.Except(old.ActiveTypes).Except(Types.Keys)) changes.Add(new($"{type} removed from the list", false));

        static string Key(PatternRule p) => JsonSerializer.Serialize(p with { Note = null, Context = p.Context is { Length: > 0 } ? p.Context : null }, Json);
        static string Name(PatternRule p) => $"{p.Type} pattern \"{Short(string.IsNullOrWhiteSpace(p.Note) ? p.Regex : p.Note)}\"";
        var (before, after) = (old.Patterns.Select(Key).ToHashSet(), Patterns.Select(Key).ToHashSet());
        foreach (var p in old.Patterns.Where(p => !after.Contains(Key(p)))) changes.Add(new($"Remove or replace {Name(p)}", true));
        foreach (var p in Patterns.Where(p => !before.Contains(Key(p)))) changes.Add(new($"Add {Name(p)}", false));

        foreach (var word in AlwaysIgnore.Except(old.AlwaysIgnore)) changes.Add(new($"Always ignore \"{Short(word)}\"", true));
        foreach (var word in old.AlwaysIgnore.Except(AlwaysIgnore)) changes.Add(new($"Stop ignoring \"{Short(word)}\"", false));
        static IEnumerable<string> Words(Policy p) => p.AlwaysCatch.SelectMany(c => c.Value.Select(w => $"\"{Short(w)}\" as {c.Key}"));
        foreach (var word in Words(this).Except(Words(old))) changes.Add(new($"Always catch {word}", false));
        foreach (var word in Words(old).Except(Words(this))) changes.Add(new($"Stop always catching {word}", true));

        if (changes.Count == 0 && !Patterns.Select(p => p.Note ?? "").SequenceEqual(old.Patterns.Select(p => p.Note ?? "")))
            changes.Add(new("Pattern descriptions or order", false));
        return changes;
    }

    private static string Short(string text) => text.Length <= 60 ? text : text[..57] + "...";

    public object ToAnalyzerRequest(string text)
    {
        var active = ActiveTypes.ToHashSet();
        var patterns = Patterns.Where(p => active.Contains(p.Type)).Select((p, i) => (object)new
        {
            name = $"pattern_{i}",
            supported_language = Language,
            supported_entity = p.Type,
            patterns = new[] { new { name = $"pattern_{i}", regex = p.Regex, score = p.Score } },
            context = p.Context ?? []
        });
        var lists = AlwaysCatch.Where(c => c.Value.Length > 0 && active.Contains(c.Key)).Select(c => (object)new
        {
            name = $"list_{c.Key}",
            supported_language = Language,
            supported_entity = c.Key,
            deny_list = c.Value
        });
        // Our own placeholders must never count as PHI, or a masked prompt could not be resent.
        var placeholders = KnownTypes.SelectMany(t => new[] { $"<{t}>", t });
        return new
        {
            text,
            language = Language,
            score_threshold = active.Min(t => Types[t]),
            entities = active,
            ad_hoc_recognizers = patterns.Concat(lists),
            allow_list = AlwaysIgnore.Concat(placeholders)
        };
    }

    /// <summary>Presidio takes one minimum score for all types, so per-type scores are applied here.</summary>
    public List<Finding> Filter(IEnumerable<Finding> findings)
    {
        var active = ActiveTypes.ToHashSet();
        return [.. findings.Where(f => active.Contains(f.EntityType) && f.Score >= Types[f.EntityType])];
    }
}
