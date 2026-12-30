namespace CyberAlarm.SyslogRelay.Domain.State;

public sealed record RelayState(
    bool IsRegistered,
    bool IsUploadBlocked,
    string StatusETag,
    string RegistrationToken)
{
    public static readonly RelayState Empty = new(
        false,
        false,
        string.Empty,
        string.Empty);

    public string? LastRunVersion { get; init; }

    /// <summary>
    /// When the current upload suspension began. Null when uploads are not suspended.
    /// </summary>
    public DateTimeOffset? UploadSuspendedAt { get; init; }

    /// <summary>
    /// When uploads may be attempted again. Null when uploads are not suspended.
    /// </summary>
    public DateTimeOffset? UploadSuspendedUntil { get; init; }

    /// <summary>
    /// Number of consecutive upload cycles that ended in an authentication rejection.
    /// </summary>
    public int ConsecutiveUploadRejections { get; init; }

    /// <summary>
    /// Why the most recent upload cycle was rejected.
    /// </summary>
    public string? LastUploadRejectionReason { get; init; }

    public RelayState WithUploadSuspensionCleared() => this with
    {
        UploadSuspendedAt = null,
        UploadSuspendedUntil = null,
        ConsecutiveUploadRejections = 0,
        LastUploadRejectionReason = null,
    };
}
