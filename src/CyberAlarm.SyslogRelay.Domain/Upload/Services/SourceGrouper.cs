using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using CyberAlarm.SyslogRelay.Common.EventBundler.Models;
using CyberAlarm.SyslogRelay.Common.Models;
using CyberAlarm.SyslogRelay.Domain.Pipeline;
using CyberAlarm.SyslogRelay.Domain.Services;
using CyberAlarm.SyslogRelay.Domain.Upload.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace CyberAlarm.SyslogRelay.Domain.Upload.Services;

/// <summary>
/// SourceGrouper service.
/// Groups Syslog events by ingestion method, then "source", then device, and writes them to the source group folder.
/// "Source" can either by the source IP or a sanitised filename part. A device level exists only when the firewall was
/// identified by a device field or the syslog header host; it adds a folder named by <see cref="DeviceHash"/>.
/// </summary>
/// <param name="fileManager">Used for file IO.</param>
/// <param name="uploadMetrics">Used for recording metrics.</param>
/// <param name="logger">Used for logging.</param>
internal class SourceGrouper(
    IFileManager fileManager,
    IOptions<RelayOptions> relayOptions,
    IOptions<PipelineOptions> pipelineOptions,
    UploadMetrics uploadMetrics,
    ILogger<SourceGrouper> logger) : ISourceGrouper
{
    /// <summary>Most device-level groups per source address in one upload; the rest stay at address level.</summary>
    public const int MaxDeviceGroupsPerSource = 100;

    /// <summary>Length of the device folder name: the first characters of the lowercase hex SHA-256 of the device ID.</summary>
    public const int DeviceHashLength = 12;

    /// <summary>
    /// Smallest share, in percent, of a file's product-matched lines that one product must have for it to be sent as
    /// the file's <c>Product</c>. Below it the group mixes firewalls (a forwarder, or a shared host name), so none is sent.
    /// </summary>
    public const int MinimumProductSharePercent = 90;

    /// <summary>Output files kept open while grouping: bounds file handles and write buffers (64 KB each).</summary>
    private const int MaxOpenOutputFiles = 32;

    private readonly IFileManager _fileManager = fileManager;
    private readonly UploadMetrics _uploadMetrics = uploadMetrics;
    private readonly ILogger<SourceGrouper> _logger = logger;
    private readonly long _maxFileSizeBytes = relayOptions.Value.RawGroupedLogsMaxFileSizeBytes;
    private readonly bool _uploadRawLogs = pipelineOptions.Value.UploadRawLogs;
    private readonly List<TempFileInfo> _metaData = [];
    private readonly Dictionary<(string Ingestion, string Source), string?> _lastDeviceBySource = [];
    private int _outputFilesCreated;

    public async Task GroupLogsBySourceAsync(CancellationToken cancellationToken)
    {
        var stopwatch = Stopwatch.StartNew();

        var inputFolder = _fileManager.GetProcessingFolder();
        var outputFolder = _fileManager.GetSourceGroupFolder();
        var temporaryFolder = _fileManager.GetTemporaryFolder();

        var inputFiles = _fileManager.ListFilesInDirectory(inputFolder).ToList();
        var totalFiles = inputFiles.Count;
        _logger.LogInformation("Found {TotalFiles} files to group", totalFiles);

        Dictionary<string, TempFileInfo> files = new();
        _metaData.Clear();
        var runState = new RunState();
        var (processedCount, failedCount) = await GroupFilesAsync(
            inputFiles, outputFolder, temporaryFolder, files, runState, stopwatch, cancellationToken);

        // Finalize all remaining temp files
        foreach (var tempFileInfo in files.Values.Where(p => _fileManager.Exists(p.TempFilePath)))
        {
            FinalizeTempFile(tempFileInfo);
        }

        ApplyRenameHints(_metaData, runState);

        // Persist events metadata to file, merging with any existing entries from a previous run
        var eventsMetaData = _metaData.ToDictionary(x => Path.GetFileName(x.OutputFilePath), x => x.TotEventsMetaData());
        var eventsMetaDataFilePath = _fileManager.GetEventsMetaDataFilePath();
        var existingMetaData = await _fileManager.DeserialiseFromFileAsync<Dictionary<string, EventsMetaData>>(eventsMetaDataFilePath, cancellationToken);
        if (existingMetaData is not null)
        {
            foreach (var entry in existingMetaData)
            {
                eventsMetaData.TryAdd(entry.Key, entry.Value);
            }
        }

        await _fileManager.SerialiseToFileAsync(eventsMetaData, eventsMetaDataFilePath, cancellationToken);

        stopwatch.Stop();
        _uploadMetrics.GroupingFilesProcessed.Add(processedCount);
        _uploadMetrics.GroupingFilesFailed.Add(failedCount);
        _uploadMetrics.GroupingOutputFilesCreated.Add(_outputFilesCreated);
        _uploadMetrics.GroupingDuration.Record(stopwatch.Elapsed.TotalMilliseconds);
        _outputFilesCreated = 0;
        _logger.LogInformation(
            "Grouping complete: {Processed} files grouped successfully, {Failed} failed out of {Total} total in {Elapsed}",
            processedCount,
            failedCount,
            totalFiles,
            stopwatch.Elapsed.ToString(@"hh\:mm\:ss"));
    }

    /// <summary>
    /// Gets the lowercase hex of the SHA-256 of a device ID, cut to <see cref="DeviceHashLength"/> characters: the
    /// device folder in the upload path. The same firewall always gets the same folder.
    /// </summary>
    /// <param name="deviceId">The unhashed device ID.</param>
    /// <returns>The folder name.</returns>
    internal static string DeviceHash(string deviceId) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(deviceId)))[..DeviceHashLength];

    private async Task<(int Processed, int Failed)> GroupFilesAsync(
        List<string> inputFiles,
        string outputFolder,
        string temporaryFolder,
        Dictionary<string, TempFileInfo> files,
        RunState runState,
        Stopwatch stopwatch,
        CancellationToken cancellationToken)
    {
        // Disposed when this method returns, which closes every output file before they are finalised.
        await using var appends = _fileManager.BeginAppendSession(MaxOpenOutputFiles);

        var failedFolder = _fileManager.GetFailedFolder();
        var totalFiles = inputFiles.Count;
        int processedCount = 0;
        int failedCount = 0;
        const int progressInterval = 100; // Log progress every 100 files

        foreach (var file in inputFiles)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                if (await GroupFileAsync(appends, file, outputFolder, temporaryFolder, files, runState, cancellationToken))
                {
                    processedCount++;
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error processing file {File}: {ErrorMessage}", file, ex.Message);
                MoveToFailedFolder(file, failedFolder);
                failedCount++;
            }

            if ((processedCount + failedCount) % progressInterval == 0)
            {
                _logger.LogInformation(
                    "Grouping progress: {Processed}/{Total} files processed ({PercentComplete:F1}%), {Failed} failed, elapsed time: {Elapsed}",
                    processedCount + failedCount,
                    totalFiles,
                    ((processedCount + failedCount) / (double)totalFiles) * 100,
                    failedCount,
                    stopwatch.Elapsed.ToString(@"hh\:mm\:ss"));
            }
        }

        return (processedCount, failedCount);
    }

    private async Task<bool> GroupFileAsync(
        IAppendSession appends,
        string file,
        string outputFolder,
        string temporaryFolder,
        Dictionary<string, TempFileInfo> files,
        RunState runState,
        CancellationToken cancellationToken)
    {
        var parsedEvents = await _fileManager.DeserialiseFromNdjson<ParsedEvent>(file, cancellationToken);
        if (parsedEvents is null)
        {
            return false;
        }

        foreach (var ingestionGroup in parsedEvents.GroupBy(log => log.EventSource.IngestionMethod))
        {
            cancellationToken.ThrowIfCancellationRequested();

            foreach (var sourceGroup in ingestionGroup.GroupBy(log => log.EventSource.GetSanitisedGroupKey()))
            {
                cancellationToken.ThrowIfCancellationRequested();

                foreach (var deviceGroup in sourceGroup.GroupBy(DeviceGroupKey))
                {
                    var device = WithFirstName(GetDeviceFolder(ingestionGroup.Key, sourceGroup.Key, deviceGroup.First(), runState), deviceGroup);
                    var tempFileInfo = await GetOutputFileAsync(appends, outputFolder, temporaryFolder, files, ingestionGroup.Key, sourceGroup.Key, device);
                    FillMissingName(tempFileInfo, device);
                    var (bundleEvents, eventCounters) = GetBundleEvents(deviceGroup, _uploadRawLogs);

                    tempFileInfo.BytesWritten += await appends.AppendAsync(bundleEvents, tempFileInfo.TempFilePath, cancellationToken);
                    tempFileInfo.SourceFiles.Add(file);
                    tempFileInfo.EventCounters.Update(eventCounters);
                    _uploadMetrics.GroupingEventsWritten.Add(bundleEvents.Count);
                }
            }
        }

        return true;
    }

    private void MoveToFailedFolder(string file, string failedFolder)
    {
        try
        {
            var failedFilePath = Path.Combine(failedFolder, Path.GetFileName(file));
            _fileManager.Move(file, failedFilePath);
            _logger.LogInformation("Moved failed file to {FailedFilePath}", failedFilePath);
        }
        catch (Exception moveEx)
        {
            _logger.LogError(moveEx, "Failed to move file {File} to failed folder: {ErrorMessage}", file, moveEx.Message);
        }
    }

    // Only a device field or the syslog header host makes a device-level group; the sender address is the source itself.
    private static string? DeviceGroupKey(ParsedEvent parsedEvent) =>
        parsedEvent.DeviceId is not null && parsedEvent.DeviceIdSource is DeviceIdSource.DeviceField or DeviceIdSource.SyslogHeader
            ? parsedEvent.DeviceId
            : null;

    // The group's first line may carry no name (for example an ignored line), so take the first line that has one.
    private static DeviceFolder? WithFirstName(DeviceFolder? device, IEnumerable<ParsedEvent> group) =>
        device is { DeviceName: null }
            ? device with { DeviceName = group.Select(e => e.DeviceName).FirstOrDefault(name => name is not null) }
            : device;

    // A file started by a nameless group picks up the name from a later group or input file.
    private static void FillMissingName(TempFileInfo file, DeviceFolder? device)
    {
        if (file.Device is { DeviceName: null } fileDevice && device?.DeviceName is { } name)
        {
            file.Device = fileDevice with { DeviceName = name };
        }
    }

    private DeviceFolder? GetDeviceFolder(IngestionMethod ingestionMethod, string source, ParsedEvent first, RunState runState)
    {
        if (DeviceGroupKey(first) is not { } deviceId)
        {
            return null;
        }

        var hash = DeviceHash(deviceId);
        var sourceKey = (ingestionMethod.ToString().ToLowerInvariant(), source);
        if (!runState.DevicesBySource.TryGetValue(sourceKey, out var devices))
        {
            devices = [];
            runState.DevicesBySource[sourceKey] = devices;
        }

        if (devices.TryGetValue(hash, out var existing))
        {
            if (existing == deviceId)
            {
                return new(hash, deviceId, first.DeviceIdSource!.Value, first.DeviceName);
            }

            // Two devices would share a folder: keep the second at address level rather than merge them.
            _logger.LogWarning("Two devices at source {Source} share device folder {DeviceHash}; the second is grouped with the source.", source, hash);
            runState.SourcesWithUngroupedDevices.Add(sourceKey);
            return null;
        }

        if (devices.Count >= MaxDeviceGroupsPerSource)
        {
            if (!runState.CapWarningLogged)
            {
                _logger.LogWarning(
                    "More than {MaxDeviceGroups} devices at one source in this upload; the rest are grouped with their source.",
                    MaxDeviceGroupsPerSource);
                runState.CapWarningLogged = true;
            }

            runState.SourcesWithUngroupedDevices.Add(sourceKey);
            return null;
        }

        devices[hash] = deviceId;
        _uploadMetrics.GroupingDeviceGroups.Add(1);
        return new(hash, deviceId, first.DeviceIdSource!.Value, first.DeviceName);
    }

    /// <summary>
    /// Rename detection. Remembers, per source, the only device seen in the last upload. When this upload again has
    /// exactly one device there and its ID differs, its files carry the old ID as <c>ReplacesDeviceId</c>. Several
    /// devices at a source make it ambiguous, so no hint is sent. Held in memory only.
    /// </summary>
    private void ApplyRenameHints(IEnumerable<TempFileInfo> runFiles, RunState runState)
    {
        foreach (var sourceFiles in runFiles.GroupBy(f => (f.Ingestion, f.Source)))
        {
            var deviceIds = sourceFiles.Where(f => f.Device is not null).Select(f => f.Device!.DeviceId).Distinct().ToList();
            if (deviceIds.Count == 0)
            {
                continue;
            }

            if (deviceIds.Count > 1 || runState.SourcesWithUngroupedDevices.Contains(sourceFiles.Key))
            {
                _lastDeviceBySource[sourceFiles.Key] = null;
                continue;
            }

            var deviceId = deviceIds[0];
            if (_lastDeviceBySource.TryGetValue(sourceFiles.Key, out var previous) && previous is not null && previous != deviceId)
            {
                foreach (var file in sourceFiles.Where(f => f.Device is not null))
                {
                    file.ReplacesDeviceId = previous;
                }

                _logger.LogDebug("The only device at source {Source} has a new ID; the upload carries a rename hint.", sourceFiles.Key.Source);
            }

            _lastDeviceBySource[sourceFiles.Key] = deviceId;
        }
    }

    private async Task<TempFileInfo> GetOutputFileAsync(IAppendSession appends, string outputFolder, string temporaryFolder, Dictionary<string, TempFileInfo> files, IngestionMethod ingestionMethod, string source, DeviceFolder? device)
    {
        var ingestionKey = ingestionMethod.ToString().ToLowerInvariant();
        var fileKey = device is null ? $"{ingestionKey}_{source}" : $"{ingestionKey}_{source}_{device.Hash}";

        TempFileInfo? tempFileInfo;
        if (!files.TryGetValue(fileKey, out tempFileInfo) || tempFileInfo.BytesWritten >= _maxFileSizeBytes)
        {
            // Finalize the previous temp file if it exists and has reached max size
            if (tempFileInfo != null)
            {
                await appends.CloseAsync(tempFileInfo.TempFilePath);
                if (File.Exists(tempFileInfo.TempFilePath))
                {
                    FinalizeTempFile(tempFileInfo);
                }
            }

            // Generate temp and output filepaths
            var tempFileName = Path.Combine(temporaryFolder, $"{Guid.NewGuid()}.tmp");
            var outputFileName = device is null
                ? Path.Combine(outputFolder, ingestionKey, source, $"{Guid.NewGuid()}.ndjson")
                : Path.Combine(outputFolder, ingestionKey, source, device.Hash, $"{Guid.NewGuid()}.ndjson");

            // Create new temp file
            _fileManager.CreateEmptyFile(tempFileName);

            tempFileInfo = new TempFileInfo(tempFileName, outputFileName, ingestionKey, source, device);
            files[fileKey] = tempFileInfo;
            _metaData.Add(tempFileInfo);
            _outputFilesCreated++;
        }

        return tempFileInfo;
    }

    private static (List<BundleEvent> Events, EventCounters EventCounters) GetBundleEvents(IEnumerable<ParsedEvent> events, bool uploadRawLogs)
    {
        List<BundleEvent> bundleEvents = [];
        var counters = new EventCounters();

        foreach (var @event in events)
        {
            counters.TotalEvents++;
            counters.CountProduct(@event.Product);

            if (@event.ParseResult?.Direction == EventDirection.Inbound)
            {
                counters.InboundEvents++;
            }

            switch (@event.ValidationStatus)
            {
                case ValidationStatus.UnableToPatternMatch:
                    counters.UnmatchedEvents++;
                    IncludeIfUploadingRawLogs(bundleEvents, @event, uploadRawLogs);
                    break;

                case ValidationStatus.UnableToParse:
                    counters.UnparsedEvents++;
                    IncludeIfUploadingRawLogs(bundleEvents, @event, uploadRawLogs);
                    break;

                case ValidationStatus.LocalOnlyEvent:
                    counters.LocalOnlyEvents++;
                    IncludeIfUploadingRawLogs(bundleEvents, @event, uploadRawLogs);
                    break;

                case ValidationStatus.OutboundEvent:
                    counters.OutboundEvents++;
                    IncludeIfUploadingRawLogs(bundleEvents, @event, uploadRawLogs);
                    break;

                case ValidationStatus.Ignored:
                    counters.IgnoredEvents++;
                    IncludeIfUploadingRawLogs(bundleEvents, @event, uploadRawLogs);
                    break;

                case ValidationStatus.ReplyPacket:
                    counters.ReplyPacketEvents++;
                    IncludeIfUploadingRawLogs(bundleEvents, @event, uploadRawLogs);
                    break;

                default:
                    TryAddBundleEvent(bundleEvents, @event, includeRawData: uploadRawLogs);
                    break;
            }
        }

        return (bundleEvents, counters);
    }

    private static void IncludeIfUploadingRawLogs(List<BundleEvent> bundleEvents, ParsedEvent @event, bool uploadRawLogs)
    {
        if (uploadRawLogs)
        {
            TryAddBundleEvent(bundleEvents, @event, includeRawData: true);
        }
    }

    private static void TryAddBundleEvent(List<BundleEvent> bundleEvents, ParsedEvent @event, bool includeRawData)
    {
        if (@event.ParseResult is null && (string.IsNullOrEmpty(@event.RawData) || !includeRawData))
        {
            return;
        }

        var rawData = includeRawData ? @event.RawData : null;
        bundleEvents.Add(new(
            @event.Timestamp,
            rawData,
            @event.PatternName,
            @event.ParseResult,
            includeRawData ? @event.ValidationStatus : null));
    }

    /// <summary>
    /// Renames a temporary file to its final .log extension and deletes all source files that contributed to it.
    /// </summary>
    /// <param name="tempFileInfo">Information about the temporary file and its source files.</param>
    private void FinalizeTempFile(TempFileInfo tempFileInfo)
    {
        try
        {
            _fileManager.Move(tempFileInfo.TempFilePath, tempFileInfo.OutputFilePath);
            _logger.LogDebug("Finalized temporary file: {TempFile} -> {FinalFile}", tempFileInfo.TempFilePath, tempFileInfo.OutputFilePath);

            // Delete all source files that contributed to this temp file
            foreach (var sourceFile in tempFileInfo.SourceFiles.Distinct())
            {
                try
                {
                    if (_fileManager.Exists(sourceFile))
                    {
                        _fileManager.Delete(sourceFile);
                        _logger.LogDebug("Deleted source file: {SourceFile}", sourceFile);
                    }
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "Failed to delete source file {SourceFile}: {ErrorMessage}", sourceFile, ex.Message);
                }
            }
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to finalize temporary file {TempFile}: {ErrorMessage}", tempFileInfo.TempFilePath, ex.Message);
        }
    }

    /// <summary>
    /// Tracks temporary file information and the source files that contributed to it.
    /// </summary>
    private sealed class TempFileInfo(
        string tempFilePath,
        string outputFilePath,
        string ingestion,
        string source,
        DeviceFolder? device)
    {
        public string TempFilePath { get; } = tempFilePath;

        public string OutputFilePath { get; } = outputFilePath;

        public string Ingestion { get; } = ingestion;

        public string Source { get; } = source;

        public DeviceFolder? Device { get; set; } = device;

        public string? ReplacesDeviceId { get; set; }

        public long BytesWritten { get; set; }

        public HashSet<string> SourceFiles { get; } = [];

        public EventCounters EventCounters { get; } = new();

        public EventsMetaData TotEventsMetaData() =>
            new(
                Ingestion,
                Source,
                EventCounters.TotalEvents,
                EventCounters.UnmatchedEvents,
                EventCounters.UnparsedEvents,
                EventCounters.LocalOnlyEvents,
                EventCounters.OutboundEvents,
                EventCounters.IgnoredEvents,
                Device?.DeviceId,
                Device?.Source.ToString(),
                Device?.DeviceName,
                ReplacesDeviceId,
                EventCounters.InboundEvents,
                EventCounters.ReplyPacketEvents,
                EventCounters.DominantProduct());
    }

    private sealed record DeviceFolder(string Hash, string DeviceId, DeviceIdSource Source, string? DeviceName);

    /// <summary>State for one grouping run.</summary>
    private sealed class RunState
    {
        /// <summary>Gets, per source, the device folders in use: hash to device ID.</summary>
        public Dictionary<(string Ingestion, string Source), Dictionary<string, string>> DevicesBySource { get; } = [];

        /// <summary>Gets the sources where a device was over the cap or collided, so its events stayed at address level.</summary>
        public HashSet<(string Ingestion, string Source)> SourcesWithUngroupedDevices { get; } = [];

        public bool CapWarningLogged { get; set; }
    }

    /// <summary>Event counts for one file's group, added up as events are grouped.</summary>
    private sealed class EventCounters
    {
        public int TotalEvents { get; set; }

        public int UnmatchedEvents { get; set; }

        public int UnparsedEvents { get; set; }

        public int LocalOnlyEvents { get; set; }

        public int OutboundEvents { get; set; }

        public int IgnoredEvents { get; set; }

        public int InboundEvents { get; set; }

        public int ReplyPacketEvents { get; set; }

        /// <summary>Gets the lines matched per firewall product. Lines whose pattern names no product are not counted.</summary>
        public Dictionary<string, int> ProductEvents { get; } = new(StringComparer.Ordinal);

        public void CountProduct(string? product)
        {
            if (!string.IsNullOrEmpty(product))
            {
                ProductEvents[product] = ProductEvents.GetValueOrDefault(product) + 1;
            }
        }

        /// <summary>
        /// Gets the product with the most lines, when it has at least <see cref="MinimumProductSharePercent"/> percent of
        /// the lines that named a product; otherwise null.
        /// </summary>
        /// <returns>The product, or null when no product was matched or none dominates.</returns>
        public string? DominantProduct()
        {
            string? top = null;
            long topCount = 0;
            long total = 0;

            foreach (var (product, count) in ProductEvents)
            {
                total += count;
                if (count > topCount)
                {
                    top = product;
                    topCount = count;
                }
            }

            return top is not null && topCount * 100 >= total * MinimumProductSharePercent ? top : null;
        }

        public void Update(EventCounters eventCounters)
        {
            TotalEvents += eventCounters.TotalEvents;
            UnmatchedEvents += eventCounters.UnmatchedEvents;
            UnparsedEvents += eventCounters.UnparsedEvents;
            LocalOnlyEvents += eventCounters.LocalOnlyEvents;
            OutboundEvents += eventCounters.OutboundEvents;
            IgnoredEvents += eventCounters.IgnoredEvents;
            InboundEvents += eventCounters.InboundEvents;
            ReplyPacketEvents += eventCounters.ReplyPacketEvents;

            foreach (var (product, count) in eventCounters.ProductEvents)
            {
                ProductEvents[product] = ProductEvents.GetValueOrDefault(product) + count;
            }
        }
    }
}
