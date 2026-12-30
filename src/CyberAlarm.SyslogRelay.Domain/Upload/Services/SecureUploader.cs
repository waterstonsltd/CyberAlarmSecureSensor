using System.Diagnostics;
using CyberAlarm.SyslogRelay.Domain.Extensions;
using CyberAlarm.SyslogRelay.Domain.Services;
using CyberAlarm.SyslogRelay.Domain.Status;
using CyberAlarm.SyslogRelay.Domain.Upload.Services.Channels;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace CyberAlarm.SyslogRelay.Domain.Upload.Services;

/// <summary>
/// SecureUploader service.
/// Uploads bundled files from the upload folder to secure storage.
/// Tries each registered upload channel in order; if one signals <see cref="UploadAttemptResult.TryNextChannel"/>,
/// the next channel in the list is used for the remaining files.
/// </summary>
/// <param name="fileManager">Used for file IO.</param>
/// <param name="rsaKeyProvider">Provides private RSA key for authentication and JWT signing.</param>
/// <param name="statusService">Used to retrieve the host name for the required "bucket" for the account.</param>
/// <param name="channelFactories">Ordered list of upload channel factories tried in sequence.</param>
/// <param name="options">Provides the user's connection details.</param>
/// <param name="logger">Used for logging.</param>
internal class SecureUploader(
    IFileManager fileManager,
    IRsaKeyProvider rsaKeyProvider,
    IStatusService statusService,
    IEnumerable<IUploadChannelFactory> channelFactories,
    IOptions<RelayOptions> options,
    IUploadSuspensionPolicy suspensionPolicy,
    IUploadRetentionService retentionService,
    TimeProvider timeProvider,
    UploadMetrics uploadMetrics,
    ILogger<SecureUploader> logger) : ISecureUploader
{
    private const string AuthenticationRejectionReason = "upload token request rejected with HTTP 403";

    /// <summary>
    /// How long a channel is passed over after it rejects the sensor's credentials, before it is tried again.
    /// </summary>
    private static readonly TimeSpan ChannelSkipPeriod = TimeSpan.FromHours(24);

    private readonly IFileManager _fileManager = fileManager;
    private readonly IRsaKeyProvider _rsaKeyProvider = rsaKeyProvider;
    private readonly IStatusService _statusService = statusService;
    private readonly List<IUploadChannelFactory> _channelFactories = channelFactories.ToList();
    private readonly RelayOptions _relayOptions = options.Value;
    private readonly IUploadSuspensionPolicy _suspensionPolicy = suspensionPolicy;
    private readonly IUploadRetentionService _retentionService = retentionService;
    private readonly TimeProvider _timeProvider = timeProvider;
    private readonly UploadMetrics _uploadMetrics = uploadMetrics;
    private readonly ILogger<SecureUploader> _logger = logger;

    // Held in memory only, so a restart tries every channel again.
    private readonly Dictionary<int, DateTimeOffset> _channelSkippedUntil = [];

    public async Task<UploadResult> UploadFilesAsync(CancellationToken cancellationToken)
    {
        _retentionService.PruneExpiredFiles();

        var suspension = await _suspensionPolicy.GetActiveSuspensionAsync(cancellationToken);
        if (suspension is not null)
        {
            _logger.LogWarning(
                "Uploads are suspended since {SuspendedSince:u} after repeated rejections ({Reason}). Skipping upload; the next attempt is due after {NextAttempt:u}.",
                suspension.Since,
                suspension.Reason,
                suspension.Until);
            return UploadResult.Suspended;
        }

        var stopwatch = Stopwatch.StartNew();

        var inputFolder = _fileManager.GetUploadFolder();
        var filesToUpload = _fileManager.ListFilesInDirectory(inputFolder).ToList();
        var totalFiles = filesToUpload.Count;

        if (totalFiles == 0)
        {
            _logger.LogInformation("No files to upload");
            return UploadResult.Empty;
        }

        _logger.LogInformation("Found {TotalFiles} files to upload", totalFiles);

        var status = await _statusService.GetStatusAsync(cancellationToken);
        var storageAccountName = status.StorageAccounts[_relayOptions.Bucket];

        if (!IsValidStorageAccountName(storageAccountName))
        {
            _logger.LogError("Storage account name '{StorageAccountName}' contains invalid characters.", storageAccountName);
            return UploadResult.Empty;
        }

        var privateKey = await _rsaKeyProvider.GetPrivateKeyPem(cancellationToken);
        var context = new UploadContext(storageAccountName, privateKey, status, _relayOptions);

        int uploadedCount = 0;
        int failedCount = 0;
        const int progressInterval = 100; // Log progress every 100 files

        int fileIndex = 0;
        int factoryIndex = GetFirstChannelIndex();
        bool authenticationRejected = false;
        IUploadChannel? activeChannel = null;
        try
        {
            while (fileIndex < filesToUpload.Count)
            {
                cancellationToken.ThrowIfCancellationRequested();

                activeChannel ??= _channelFactories[factoryIndex].Create(context);

                var file = filesToUpload[fileIndex];
                var targetPath = GetTargetFilePath(file, inputFolder);
                var outcome = await activeChannel.UploadFileAsync(file, targetPath, cancellationToken);

                if (IsFallback(outcome))
                {
                    SkipChannelIfAuthenticationRejected(outcome, factoryIndex);
                    await activeChannel.DisposeAsync();
                    activeChannel = null;
                    factoryIndex++;

                    if (factoryIndex >= _channelFactories.Count)
                    {
                        _logger.LogError("All upload channels exhausted. Aborting upload cycle.");
                        break;
                    }

                    _logger.LogWarning(
                        "Upload channel signalled fallback. Switching to next channel ({Remaining} file(s) remaining).",
                        filesToUpload.Count - fileIndex);

                    continue; // Retry the current file with the next channel
                }

                (uploadedCount, failedCount) = CountOutcome(outcome, uploadedCount, failedCount);

                authenticationRejected = outcome == UploadFileOutcome.AuthenticationRejected;

                if (outcome is UploadFileOutcome.FailedStop or UploadFileOutcome.Blocked or UploadFileOutcome.AuthenticationRejected)
                {
                    break;
                }

                // Log progress at intervals
                LogProgressIfNeeded(uploadedCount, failedCount, totalFiles, progressInterval, stopwatch.Elapsed);

                fileIndex++;
            }
        }
        finally
        {
            await (activeChannel?.DisposeAsync() ?? ValueTask.CompletedTask);
        }

        stopwatch.Stop();
        _uploadMetrics.CycleDuration.Record(stopwatch.Elapsed.TotalMilliseconds);

        await RecordCycleOutcomeAsync(uploadedCount, authenticationRejected, cancellationToken);

        _logger.LogInformation(
            "Upload complete: {Uploaded} files uploaded successfully, {Failed} failed out of {Total} total in {Elapsed}",
            uploadedCount,
            failedCount,
            totalFiles,
            stopwatch.Elapsed.ToString(@"hh\:mm\:ss"));

        return new UploadResult(uploadedCount, failedCount);
    }

    private static (int Uploaded, int Failed) CountOutcome(UploadFileOutcome outcome, int uploaded, int failed) => outcome switch
    {
        UploadFileOutcome.Uploaded => (uploaded + 1, failed),
        UploadFileOutcome.Failed or UploadFileOutcome.FailedStop => (uploaded, failed + 1),
        _ => (uploaded, failed),
    };

    private static bool IsFallback(UploadFileOutcome outcome) =>
        outcome is UploadFileOutcome.TryNextChannel or UploadFileOutcome.TryNextChannelAuthenticationRejected;

    /// <summary>
    /// Returns the index of the first channel to try, passing over channels whose credentials were recently rejected.
    /// </summary>
    private int GetFirstChannelIndex()
    {
        var now = _timeProvider.GetUtcNow();
        var index = 0;

        // The last channel is never passed over, so there is always one to try.
        while (index < _channelFactories.Count - 1 && IsChannelSkipped(index, now))
        {
            index++;
        }

        if (index > 0)
        {
            _logger.LogInformation(
                "Skipping {Count} upload channel(s) whose credentials were recently rejected; they will be tried again later.",
                index);
        }

        return index;
    }

    // A skip that ends further away than the skip period means the clock has moved back, so it is ignored.
    private bool IsChannelSkipped(int index, DateTimeOffset now) =>
        _channelSkippedUntil.TryGetValue(index, out var until)
        && until > now
        && until - now <= ChannelSkipPeriod;

    private void SkipChannelIfAuthenticationRejected(UploadFileOutcome outcome, int factoryIndex)
    {
        if (outcome != UploadFileOutcome.TryNextChannelAuthenticationRejected)
        {
            return;
        }

        var skipUntil = _timeProvider.GetUtcNow() + ChannelSkipPeriod;
        _channelSkippedUntil[factoryIndex] = skipUntil;

        _logger.LogWarning(
            "Upload channel {ChannelNumber} rejected the sensor's credentials. It will be passed over until {SkipUntil:u}.",
            factoryIndex + 1,
            skipUntil);
    }

    private async Task RecordCycleOutcomeAsync(int uploadedCount, bool authenticationRejected, CancellationToken cancellationToken)
    {
        if (uploadedCount > 0)
        {
            await _suspensionPolicy.RecordSuccessAsync(cancellationToken);
        }

        if (authenticationRejected)
        {
            await _suspensionPolicy.RecordRejectionAsync(AuthenticationRejectionReason, cancellationToken);
        }
    }

    private void LogProgressIfNeeded(int uploaded, int failed, int total, int interval, TimeSpan elapsed)
    {
        if ((uploaded + failed) % interval == 0)
        {
            _logger.LogInformation(
                "Upload progress: {Uploaded}/{Total} files uploaded ({PercentComplete:F1}%), {Failed} failed, elapsed time: {Elapsed}",
                uploaded + failed,
                total,
                ((uploaded + failed) / (double)total) * 100,
                failed,
                elapsed.ToString(@"hh\:mm\:ss"));
        }
    }

    private static string GetTargetFilePath(string inputFilePath, string inputFolder)
    {
        // Note that SFTP always uses '/' as the directory separator regardless of the OS we're running
        return inputFilePath
            .Replace(inputFolder, string.Empty)
            .Replace(Path.AltDirectorySeparatorChar, Path.DirectorySeparatorChar)
            .Replace(Path.DirectorySeparatorChar, '/')
            .Trim('/');
    }

    /// <summary>
    /// Azure storage account names must be 3-24 lowercase alphanumeric characters only.
    /// Validating prevents host-injection attacks via a compromised server-supplied status response.
    /// </summary>
    private static bool IsValidStorageAccountName(string? name) =>
        !string.IsNullOrEmpty(name) &&
        name.Length >= 3 &&
        name.Length <= 24 &&
        name.All(c => char.IsAsciiLetterLower(c) || char.IsAsciiDigit(c));
}
