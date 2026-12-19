using System.Buffers;
using System.Text;
using System.Text.RegularExpressions;

namespace ProPHIbit.Server;

/// <summary>
/// Finds PHI in FHIR JSON by field. Presidio needs sentences to recognize a name, and JSON has none.
/// The reader is forgiving: the JSON can sit inside a prompt, have line numbers, be cut off, or be a string inside other JSON.
/// </summary>
public static partial class FhirFinder
{
    /// <summary>Files held as base64, which nothing can check. Always masked: it isn't one of the types in the rules.</summary>
    public const string Attachment = "FHIR_ATTACHMENT";

    private const string Person = "PERSON", Location = "LOCATION", Phone = "PHONE_NUMBER", Email = "EMAIL_ADDRESS", RecordId = "MRN", Date = "PATIENT_DATE";
    private const int MaxNesting = 3;

    // Not about a patient, so their names, addresses and IDs are left to Presidio.
    private static readonly HashSet<string> NotPatient =
    [
        "Organization", "Practitioner", "PractitionerRole", "Location", "HealthcareService", "Endpoint", "InsurancePlan", "Medication", "Substance", "OperationOutcome",
        "StructureDefinition", "StructureMap", "ValueSet", "CodeSystem", "ConceptMap", "CapabilityStatement", "OperationDefinition", "SearchParameter",
        "ImplementationGuide", "NamingSystem", "CompartmentDefinition", "GraphDefinition", "MessageDefinition", "TerminologyCapabilities", "Questionnaire",
        "Library", "Measure", "PlanDefinition", "ActivityDefinition", "ExampleScenario", "TestScript"
    ];
    private static readonly HashSet<string> People = ["Patient", "RelatedPerson", "Person"];
    private static readonly HashSet<string> PersonReferences = ["patient", "subject", "beneficiary", "subscriber", "policyHolder"];
    private static readonly HashSet<string> IdFields =
        ["subscriberId", "preAuthRef", "serialNumber", "deviceIdentifier", "carrierHRF", "carrierAIDC"];
    private static readonly HashSet<string> FreeText =
    [
        "div", "text", "display", "description", "comment", "title", "name", "conclusion", "detail", "details", "patientInstruction",
        "valueString", "valueMarkdown", "valueAnnotation", "contentString", "instruction", "note"
    ];

    [GeneratedRegex("^[A-Z][A-Za-z]{2,50}$")]
    private static partial Regex ResourceName();

    // A year alone can stay under HIPAA's Safe Harbor rule.
    [GeneratedRegex(@"^\d{4}-(?:0[1-9]|1[0-2])(?:-\d{2}(?:T[\d:.]*(?:Z|[+-][\d:]+)?)?)?$")]
    private static partial Regex WholeDate();

    [GeneratedRegex(@"(?<!\d)\d{4}-(?:0[1-9]|1[0-2])-\d{2}(?:[T ]\d{2}:\d{2}[\d:.]*(?:Z|[+-]\d{2}:?\d{2})?)?(?!\d)")]
    private static partial Regex DateInText();

    [GeneratedRegex(@"(?<![A-Za-z])(?<type>[A-Z][A-Za-z]{2,50})/(?<id>[A-Za-z0-9\-.]{1,64})(?=$|/_history|[?#|])")]
    private static partial Regex Reference();

    [GeneratedRegex(@"[?&](?:[\w\-.]*(?:identifier|name|family|given|birthdate|patient|subject|beneficiary|subscriber|phone|email|telecom|address[\w\-]*)|_id)(?::[\w\-]+)?=(?<value>[^&#]+)", RegexOptions.IgnoreCase)]
    private static partial Regex SearchValue();

    private sealed class Node(string? key, Node? parent, bool isArray)
    {
        private Dictionary<string, string>? _fields;
        public string? Key => key;
        public Node? Parent => parent;
        public bool IsArray => isArray;
        public string? OwnType { get; set; }
        /// <summary>The type of the nearest resource around this point.</summary>
        public string? Resource { get; set; }
        public string? this[string field] => _fields?.GetValueOrDefault(field);
        public void Add(string field, string value) => (_fields ??= []).TryAdd(field, value);
        /// <summary>The object around this one, skipping lists.</summary>
        public Node? Outer
        {
            get
            {
                var node = parent;
                while (node is { IsArray: true }) node = node.Parent;
                return node;
            }
        }
    }

    /// <summary>A string value and where each of its characters came from.</summary>
    private sealed record Entry(string Key, Node Owner, string Value, int Start, int[]? Map)
    {
        public int Position(int index) => Map is null ? Start + index : Map[index];
    }

    /// <summary>Positions count Unicode characters, as Presidio's do.</summary>
    public static List<Finding> Find(string text)
    {
        if (!text.Contains("resourceType", StringComparison.Ordinal)) return [];
        var found = new List<Finding>();
        Scan(text, found, 0);

        var result = new List<Finding>();
        var end = 0;
        foreach (var f in found.OrderBy(f => f.Start).ThenByDescending(f => f.End))
        {
            if (f.End <= end) continue;
            result.Add(f with { Start = Math.Max(f.Start, end) });
            end = f.End;
        }
        return text.Any(char.IsSurrogate) ? ToCharacters(text, result) : result;
    }

    /// <summary>Adds Presidio's findings to these, cutting away any part already covered.</summary>
    public static List<Finding> Merge(List<Finding> fields, List<Finding> detected)
    {
        if (fields.Count == 0) return detected;
        var merged = new List<Finding>(fields);
        foreach (var finding in detected)
        {
            var start = finding.Start;
            // The fields are in order and never overlap, so start at the first one that could touch this finding.
            var (low, high) = (0, fields.Count);
            while (low < high)
            {
                var middle = (low + high) / 2;
                if (fields[middle].End <= start) low = middle + 1; else high = middle;
            }
            for (; low < fields.Count && fields[low].Start < finding.End; low++)
            {
                if (fields[low].Start > start) merged.Add(finding with { Start = start, End = fields[low].Start });
                start = fields[low].End;
            }
            if (start < finding.End) merged.Add(finding with { Start = start });
        }
        return merged;
    }

    private static bool Scan(string text, List<Finding> found, int nesting)
    {
        if (nesting > MaxNesting || !text.Contains("resourceType", StringComparison.Ordinal)) return false;
        var (nodes, entries) = Read(text);

        // JSON held in a string, such as a tool's output.
        var any = false;
        foreach (var entry in entries.Where(e => e.Value.Contains("resourceType", StringComparison.Ordinal)))
        {
            var inner = new List<Finding>();
            any |= Scan(entry.Value, inner, nesting + 1);
            found.AddRange(inner.Select(f => f with { Start = entry.Position(f.Start), End = entry.Position(f.End) }));
        }

        // Parents come before their children in the list.
        foreach (var node in nodes) any |= (node.Resource = node.OwnType ?? node.Parent?.Resource) is not null;
        if (any) { FindFields(entries, found); return true; }

        // Escaped JSON that isn't inside a string here, such as a curl command.
        if (!text.Contains("\\\"resourceType", StringComparison.Ordinal)) return false;
        var (plain, map) = Unescape(text, 0, text.Length);
        var escaped = new List<Finding>();
        any = Scan(plain, escaped, nesting + 1);
        found.AddRange(escaped.Select(f => f with { Start = map![f.Start], End = map[f.End] }));
        return any;
    }

    private static void FindFields(List<Entry> entries, List<Finding> found)
    {
        var known = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        void Add(string type, Entry entry, int start, int end)
        {
            var value = entry.Value.AsSpan(start, end - start);
            // An empty value, or one that is already a placeholder.
            if (!value.ContainsAnyExcept(" <>") || (value[0] == '<' && value[^1] == '>' && value[1..^1].IndexOfAnyExceptInRange('A', '_') < 0)) return;
            found.Add(new(type, entry.Position(start), entry.Position(end), 1));
            if (type is not (Date or Attachment) && value.Length >= (type == Person ? 3 : 4)) known.TryAdd(value.ToString(), type);
        }

        var patient = entries.Where(e => e.Owner.Resource is { } r && !NotPatient.Contains(r)).ToList();
        foreach (var entry in patient)
        {
            if (TypeOf(entry) is { } type) Add(type, entry, 0, entry.Value.Length);
            else if (IsAddress(entry))
            {
                foreach (Match m in Reference().Matches(entry.Value))
                    if (!NotPatient.Contains(m.Groups["type"].Value)) Add(RecordId, entry, m.Groups["id"].Index, m.Groups["id"].Index + m.Groups["id"].Length);
                foreach (Match m in SearchValue().Matches(entry.Value))
                    Add(RecordId, entry, m.Groups["value"].Index, m.Groups["value"].Index + m.Groups["value"].Length);
            }
        }

        // Links by UUID are only masked when the UUID is also a record's ID.
        foreach (var entry in patient.Where(e => e.Key is "reference" or "fullUrl" && e.Value.StartsWith("urn:uuid:", StringComparison.Ordinal)))
            if (known.ContainsKey(entry.Value[9..])) Add(RecordId, entry, 9, entry.Value.Length);

        // The same details repeated in descriptions and in the HTML summary.
        var search = SearchValues.Create([.. known.Keys], StringComparison.OrdinalIgnoreCase);
        var lengths = known.Keys.Select(k => k.Length).Distinct().OrderDescending().ToArray();
        var lookup = known.GetAlternateLookup<ReadOnlySpan<char>>();
        foreach (var entry in patient.Where(e => FreeText.Contains(e.Key) && TypeOf(e) is null))
        {
            foreach (Match m in DateInText().Matches(entry.Value)) found.Add(new(Date, entry.Position(m.Index), entry.Position(m.Index + m.Length), 1));
            var value = entry.Value.AsSpan();
            for (var at = 0; at < value.Length;)
            {
                var next = value[at..].IndexOfAny(search);
                if (next < 0) break;
                at += next;
                var length = 0;
                // HL7's generated HTML has anchors such as "hcPatient1", where Patient1 is the ID.
                if (at == 0 || !char.IsLetterOrDigit(value[at - 1]) || value[..at].EndsWith("\"hc"))
                    foreach (var l in lengths)
                        if (at + l <= value.Length && (at + l == value.Length || !char.IsLetterOrDigit(value[at + l]))
                            && lookup.TryGetValue(value.Slice(at, l), out var type))
                        {
                            found.Add(new(type, entry.Position(at), entry.Position(at + l), 1));
                            length = l;
                            break;
                        }
                at += Math.Max(length, 1);
            }
        }
    }

    /// <summary>The kind of PHI a whole value is, judged by its field.</summary>
    private static string? TypeOf(Entry entry)
    {
        var (key, owner, value) = (entry.Key, entry.Owner, entry.Value);
        var inside = owner.Key ?? "";
        switch (key)
        {
            case "family" or "given": return Person;
            case "text" when inside is "name" or "valueHumanName": return Person;
            case "text" when inside is "address" or "valueAddress": return Location;
            case "line" or "city" or "district" or "postalCode": return Location;
            case "value" when inside is "telecom" or "valueContactPoint":
                return owner["system"] == "email" ? Email : Phone;
            case "value" when inside.EndsWith("identifier", StringComparison.OrdinalIgnoreCase):
                return owner["system"]?.EndsWith("/us-npi", StringComparison.Ordinal) == true || IsNotPatient(owner.Outer) ? null : RecordId;
            case "display" when PersonReferences.Contains(inside) || (ReferencedType(owner) is { } type && People.Contains(type)): return Person;
            // "contained" IDs only mean something inside their own resource.
            case "id" when owner.OwnType is not null && inside != "contained": return RecordId;
            case "valueString" when owner["url"] is { } url && url.EndsWith("Number", StringComparison.Ordinal): return RecordId;
            case "data" when owner["contentType"] is not null: return Attachment;
            case "code" or "system" or "version": return null;
        }
        if (IdFields.Contains(key)) return RecordId;
        return WholeDate().IsMatch(value) ? Date : null;
    }

    private static bool IsNotPatient(Node? holder) =>
        holder is not null && (holder.Key == "assigner" || (ReferencedType(holder) is { } type && NotPatient.Contains(type)));

    private static string? ReferencedType(Node node) =>
        node["reference"] is { } reference && Reference().Match(reference) is { Success: true } m ? m.Groups["type"].Value : node["type"];

    private static bool IsAddress(Entry entry) => entry.Key switch
    {
        "reference" or "fullUrl" => true,
        "url" => entry.Owner.Key is "request" or "link" || entry.Owner["contentType"] is not null,
        "location" => entry.Owner.Key == "response",
        _ => false
    };

    /// <summary>
    /// Reads every object, list and string, without recursion so that deep nesting can't crash the server.
    /// Anything else is skipped, which is what lets line numbers and surrounding text through.
    /// </summary>
    private static (List<Node> Nodes, List<Entry> Entries) Read(string text)
    {
        var (nodes, entries) = (new List<Node>(), new List<Entry>());
        Node? current = null;
        string? key = null;
        var (openObjects, openLists) = (0, 0);
        for (var i = 0; i < text.Length; i++)
        {
            switch (text[i])
            {
                case '{' or '[':
                    current = new Node(current is { IsArray: true } ? current.Key : key, current, text[i] == '[');
                    nodes.Add(current);
                    if (current.IsArray) openLists++; else openObjects++;
                    key = null;
                    break;
                case '}' or ']':
                    key = null;
                    var isArray = text[i] == ']';
                    if ((isArray ? openLists : openObjects) == 0) break; // closes nothing
                    bool closed;
                    do
                    {
                        closed = current!.IsArray == isArray;
                        if (current.IsArray) openLists--; else openObjects--;
                        current = current.Parent;
                    } while (!closed);
                    break;
                case ',':
                    key = null;
                    break;
                case '"' when current is not null:
                    var end = i + 1;
                    while (end < text.Length && text[end] is not ('"' or '\n')) end += text[end] == '\\' ? 2 : 1;
                    if (end < text.Length && text[end] == '\n') { i = end; break; } // a stray quote: JSON strings never span lines
                    end = Math.Min(end, text.Length); // cut off partway: still worth checking
                    var (value, map) = Unescape(text, i + 1, end);
                    var start = i + 1;
                    i = end;
                    if (!current.IsArray && key is null)
                    {
                        var next = end + 1;
                        while (next < text.Length && char.IsWhiteSpace(text[next])) next++;
                        if (next < text.Length && text[next] == ':') key = value;
                        break;
                    }
                    var name = current.IsArray ? current.Key : key;
                    key = null;
                    if (name is null) break;
                    if (!current.IsArray)
                    {
                        if (name == "resourceType" && ResourceName().IsMatch(value)) current.OwnType = value;
                        if (value.Length <= 2000) current.Add(name, value);
                    }
                    entries.Add(new(name, current, value, start, map));
                    break;
            }
        }
        return (nodes, entries);
    }

    /// <summary>Undoes JSON's escapes. The map gives each character's place in the source, or is null if nothing moved.</summary>
    private static (string Value, int[]? Map) Unescape(string text, int start, int end)
    {
        if (text.AsSpan(start, end - start).IndexOf('\\') < 0) return (text[start..end], null);
        var value = new StringBuilder(end - start);
        var map = new List<int>(end - start + 1);
        for (var i = start; i < end;)
        {
            map.Add(i);
            if (text[i] != '\\' || i + 1 >= end) { value.Append(text[i++]); continue; }
            if (text[i + 1] == 'u' && i + 6 <= end && ushort.TryParse(text.AsSpan(i + 2, 4), System.Globalization.NumberStyles.AllowHexSpecifier, null, out var code))
            {
                value.Append((char)code);
                i += 6;
                continue;
            }
            value.Append(text[i + 1] switch { 'n' => '\n', 'r' => '\r', 't' => '\t', 'b' => '\b', 'f' => '\f', var other => other });
            i += 2;
        }
        map.Add(end);
        return (value.ToString(), [.. map]);
    }

    private static List<Finding> ToCharacters(string text, List<Finding> findings)
    {
        var pairs = new int[text.Length + 1]; // how many two-part characters end before each position
        for (var i = 0; i < text.Length; i++)
            pairs[i + 1] = pairs[i] + (i > 0 && char.IsSurrogatePair(text[i - 1], text[i]) ? 1 : 0);
        return [.. findings.Select(f => f with { Start = f.Start - pairs[f.Start], End = f.End - pairs[f.End] })];
    }
}
