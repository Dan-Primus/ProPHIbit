namespace ProPHIbit.Server;

public sealed class PresidioClient(IHttpClientFactory clients, IConfiguration config)
{
    private readonly string _analyzer = config["Presidio:Analyzer"]!.TrimEnd('/');
    private readonly string _anonymizer = config["Presidio:Anonymizer"]!.TrimEnd('/');

    private sealed record AnonymizeResult(string Text);

    /// <summary>Presidio's findings, plus those found by field when the text holds FHIR JSON.</summary>
    public async Task<List<Finding>> AnalyzeAsync(Policy policy, string text, CancellationToken ct)
    {
        var detected = policy.Filter(await PostAsync<List<Finding>>($"{_analyzer}/analyze", policy.ToAnalyzerRequest(text), ct));
        var active = policy.ActiveTypes.Append(FhirFinder.Attachment).ToHashSet();
        return FhirFinder.Merge([.. FhirFinder.Find(text).Where(f => active.Contains(f.EntityType))], detected);
    }

    public async Task<string> MaskAsync(string text, IReadOnlyList<Finding> findings, CancellationToken ct) =>
        (await PostAsync<AnonymizeResult>($"{_anonymizer}/anonymize", new { text, analyzer_results = findings }, ct)).Text;

    /// <summary>Presidio's own black-out of an image. It uses Presidio's rules, not ours. Null if it can't handle the image.</summary>
    public async Task<byte[]?> BlackOutAsync(byte[] image, CancellationToken ct)
    {
        using var http = clients.CreateClient("presidio");
        using var form = new MultipartFormDataContent { { new ByteArrayContent(image), "image", "image" } };
        using var response = await http.PostAsync($"{config["Presidio:ImageRedactor"]!.TrimEnd('/')}/redact", form, ct);
        return response.IsSuccessStatusCode ? await response.Content.ReadAsByteArrayAsync(ct) : null;
    }

    /// <summary>The types Presidio can find without any rules of ours.</summary>
    public async Task<string[]> GetTypesAsync(string language, CancellationToken ct)
    {
        using var http = clients.CreateClient("presidio");
        return await http.GetFromJsonAsync<string[]>($"{_analyzer}/supportedentities?language={Uri.EscapeDataString(language)}", ct) ?? [];
    }

    public async Task<bool> IsHealthyAsync(CancellationToken ct)
    {
        try
        {
            using var http = clients.CreateClient("presidio");
            foreach (var url in new[] { _analyzer, _anonymizer })
            {
                using var response = await http.GetAsync($"{url}/health", ct);
                if (!response.IsSuccessStatusCode) return false;
            }
            return true;
        }
        catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException)
        {
            return false;
        }
    }

    private async Task<T> PostAsync<T>(string url, object body, CancellationToken ct)
    {
        using var http = clients.CreateClient("presidio");
        using var response = await http.PostAsJsonAsync(url, body, Policy.Json, ct);
        // Presidio's error text can quote the input, so only the status is reported.
        if (!response.IsSuccessStatusCode)
            throw new HttpRequestException($"{new Uri(url).AbsolutePath} returned {(int)response.StatusCode}");
        return await response.Content.ReadFromJsonAsync<T>(Policy.Json, ct)
            ?? throw new HttpRequestException($"{new Uri(url).AbsolutePath} returned no data");
    }
}
