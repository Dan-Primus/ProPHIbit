namespace ProPHIbit.Server;

/// <summary>Purges expired data at startup and then daily.</summary>
public sealed class RetentionJob(Store store, ILogger<RetentionJob> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromDays(1));
        do
        {
            try
            {
                logger.LogInformation("Retention purge: {Summary}", await store.PurgeAsync("system", ct));
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogError(ex, "Retention purge failed. Expired data is still stored.");
            }
        } while (await timer.WaitForNextTickAsync(ct));
    }
}
