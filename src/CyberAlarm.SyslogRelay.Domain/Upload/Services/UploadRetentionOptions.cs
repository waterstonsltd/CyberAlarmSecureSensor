namespace CyberAlarm.SyslogRelay.Domain.Upload.Services;

public sealed class UploadRetentionOptions
{
    /// <summary>
    /// Bundled files waiting to upload (and failed files) older than this many days are deleted, so a sensor
    /// that cannot upload for a long time cannot fill the disk.
    /// </summary>
    public int UploadRetentionDays { get; init; } = 7;
}
