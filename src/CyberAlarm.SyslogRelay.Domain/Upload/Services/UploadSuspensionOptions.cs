namespace CyberAlarm.SyslogRelay.Domain.Upload.Services;

public sealed class UploadSuspensionOptions
{
    /// <summary>
    /// Consecutive authentication-rejected upload cycles before uploads are suspended.
    /// </summary>
    public int UploadSuspensionRejectionThreshold { get; init; } = 3;

    public int UploadSuspensionInitialMinutes { get; init; } = 60;

    public int UploadSuspensionMaximumMinutes { get; init; } = 1440;
}
