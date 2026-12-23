namespace CyberAlarm.SyslogRelay.Domain.Upload.Services;

internal interface IUploadRetentionService
{
    /// <summary>
    /// Deletes files in the upload and failed folders that are older than the retention period.
    /// </summary>
    /// <returns>The number of files deleted.</returns>
    int PruneExpiredFiles();
}
