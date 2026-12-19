using System.Text.Json;
using System.Text.RegularExpressions;

namespace ProPHIbit.Server;

/// <summary>
/// Stops tool calls that could write a masking placeholder over the real value.
/// Shell commands that clearly only read are let through. Anything unclear is not.
/// </summary>
public static partial class PlaceholderGuard
{
    // Left out on purpose because they can write files or run programs:
    // sort (-o), uniq (second argument), sed (-i), find (-delete, -exec), git (--output), awk, tee, xargs.
    private static readonly HashSet<string> ReadOnlyCommands = new(StringComparer.OrdinalIgnoreCase)
    {
        "cd", "grep", "egrep", "fgrep", "rg", "cat", "head", "tail", "wc", "ls", "cut", "cmp", "echo", "printf",
        "findstr", "Select-String", "sls", "Get-Content", "gc", "Write-Output"
    };

    // Single-quoted text is literal. Double-quoted text is too, unless it holds $( or a backtick.
    [GeneratedRegex("""'[^']*'|"[^"`]*" """, RegexOptions.IgnorePatternWhitespace)]
    private static partial Regex Quoted();

    [GeneratedRegex(@"\d?>&\d|\d?>\s?(?:/dev/null|\$null)(?![\w./\\-])")]
    private static partial Regex HarmlessRedirect();

    public static bool Blocks(string? toolName, string content, IEnumerable<string> types)
    {
        var placeholders = types.Select(t => $"<{t}>").ToList();
        bool HasPlaceholder(string text) => placeholders.Any(p => text.Contains(p, StringComparison.Ordinal));

        var values = new List<string> { content };
        string? command = null;
        try
        {
            using var json = JsonDocument.Parse(content);
            if (json.RootElement.ValueKind == JsonValueKind.Object)
                foreach (var property in json.RootElement.EnumerateObject().Where(p => p.Value.ValueKind == JsonValueKind.String))
                {
                    values.Add(property.Value.GetString()!);
                    if (property.Name == "command") command = property.Value.GetString();
                }
        }
        catch (JsonException)
        {
            // Not JSON: judged as plain text, and never as a read-only command.
        }

        if (!values.Any(HasPlaceholder)) return false;
        return !(toolName is "Bash" or "PowerShell" && command is not null && IsReadOnly(command));
    }

    internal static bool IsReadOnly(string command)
    {
        // Escaped and curly quotes are read differently by different shells, so where text ends is unclear.
        if (command.Contains("\\\"") || command.Contains("\\'") || command.IndexOfAny(['\u2018', '\u2019', '\u201a', '\u201b', '\u201c', '\u201d', '\u201e']) >= 0)
            return false;

        var isPlain = true;
        var bare = Quoted().Replace(command, m =>
        {
            if (m.Value[0] == '"' && m.Value.Contains("$(")) isPlain = false;
            return "_";
        });
        if (!isPlain) return false;

        bare = HarmlessRedirect().Replace(bare, " ").Replace("&&", ";");
        // What is left outside quotes must hold no redirect, substitution, block, comment, background job or open quote.
        if (bare.IndexOfAny(['<', '>', '`', '(', ')', '{', '}', '#', '&', '\'', '"']) >= 0) return false;

        var parts = bare.Split([';', '|', '\n', '\r'], StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
        return parts.Length > 0 && parts.All(part =>
        {
            var words = part.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (!ReadOnlyCommands.Contains(words[0])) return false;
            // ripgrep can run another program on each file. A quoted option could hide that one.
            return !words[0].Equals("rg", StringComparison.OrdinalIgnoreCase)
                || !(command.Contains("--pre") || command.Contains("--hostname-bin"));
        });
    }
}
