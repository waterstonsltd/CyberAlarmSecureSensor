namespace CyberAlarm.SyslogRelay.Domain.Upload.Services;

/// <summary>
/// Decides when uploads are suspended after repeated authentication rejections, and for how long.
/// </summary>
internal interface IUploadSuspensionPolicy
{
    /// <summary>
    /// Returns the active suspension, or null when uploads may be attempted.
    /// </summary>
    Task<UploadSuspension?> GetActiveSuspensionAsync(CancellationToken cancellationToken);

    /// <summary>
    /// Records that an upload cycle ended in an authentication rejection. Call at most once per cycle.
    /// </summary>
    Task RecordRejectionAsync(string reason, CancellationToken cancellationToken);

    /// <summary>
    /// Records a successful upload, clearing the failure count and any suspension.
    /// </summary>
    Task RecordSuccessAsync(CancellationToken cancellationToken);
}

/// <summary>
/// Source of randomness for back-off jitter, so tests can be deterministic.
/// </summary>
internal interface IJitterSource
{
    /// <summary>
    /// Returns a value in the range [0, 1).
    /// </summary>
    double NextDouble();
}

internal sealed record UploadSuspension(DateTimeOffset Since, DateTimeOffset Until, string? Reason);
