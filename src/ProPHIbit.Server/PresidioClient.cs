namespace ProPHIbit.Server;

public sealed class PresidioClient(IHttpClientFactory clients, IConfiguration config, Policy policy)
{
    private readonly string _analyzer = config["Presidio:Analyzer"]!.TrimEnd('/');
    private readonly string _anonymizer = config["Presidio:Anonymizer"]!.TrimEnd('/');

    private sealed record AnonymizeResult(string Text);

    public async Task<List<Finding>> AnalyzeAsync(string text, CancellationToken ct) =>
        policy.Filter(await PostAsync<List<Finding>>($"{_analyzer}/analyze", policy.ToAnalyzerRequest(text), ct));

    public async Task<string> MaskAsync(string text, IReadOnlyList<Finding> findings, CancellationToken ct) =>
        (await PostAsync<AnonymizeResult>($"{_anonymizer}/anonymize", new { text, analyzer_results = findings }, ct)).Text;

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
