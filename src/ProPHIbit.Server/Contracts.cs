namespace ProPHIbit.Server;

public sealed record CheckRequest(
    string? Event, string? Content, string? SessionId, string? PromptId, string? ToolName, string? Machine);

public sealed record FindingCount(string Type, int Count);

public sealed record CheckResponse(
    Guid CheckId, string Action, string? MaskedContent, IReadOnlyList<FindingCount> Findings, string PolicyVersion, bool LogOnly, bool CanOverride);

public sealed record OverrideRequest(Guid CheckId);

/// <summary>One detection. Property names match Presidio's JSON.</summary>
public sealed record Finding(string EntityType, int Start, int End, double Score);

public sealed record User(string Name, bool IsAdmin);

public sealed record CheckRecord(
    Guid CheckId, string UserName, CheckRequest Request, string Action, string PolicyVersion,
    int DurationMs, string? MaskedContent, IReadOnlyList<Finding> Findings);
