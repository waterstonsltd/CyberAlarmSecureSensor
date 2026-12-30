using CyberAlarm.SyslogRelay.Domain.Services;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace CyberAlarm.SyslogRelay.Domain.Upload.Services;

internal sealed class UploadRetentionService(
    IFileManager fileManager,
    TimeProvider timeProvider,
    IOptions<UploadRetentionOptions> options,
    ILogger<UploadRetentionService> logger) : IUploadRetentionService
{
    private readonly IFileManager _fileManager = fileManager;
    private readonly TimeProvider _timeProvider = timeProvider;
    private readonly UploadRetentionOptions _options = options.Value;
    private readonly ILogger<UploadRetentionService> _logger = logger;

    public int PruneExpiredFiles()
    {
        if (_options.UploadRetentionDays <= 0)
        {
            return 0;
        }

        var cutoff = _timeProvider.GetUtcNow() - TimeSpan.FromDays(_options.UploadRetentionDays);
        var deleted = PruneFolder(_fileManager.GetUploadFolder(), cutoff) + PruneFolder(_fileManager.GetFailedFolder(), cutoff);

        if (deleted > 0)
        {
            _logger.LogWarning(
                "Deleted {Count} file(s) older than {Days} days that could not be uploaded.",
                deleted,
                _options.UploadRetentionDays);
        }

        return deleted;
    }

    private int PruneFolder(string folder, DateTimeOffset cutoff)
    {
        var deleted = 0;

        foreach (var file in _fileManager.ListFilesInDirectory(folder).ToList())
        {
            try
            {
                if (_fileManager.GetLastWriteTimeUtc(file) >= cutoff)
                {
                    continue;
                }

                _fileManager.Delete(file);
                deleted++;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                _logger.LogWarning(ex, "Failed to delete expired file '{File}'.", file);
            }
        }

        return deleted;
    }
}
