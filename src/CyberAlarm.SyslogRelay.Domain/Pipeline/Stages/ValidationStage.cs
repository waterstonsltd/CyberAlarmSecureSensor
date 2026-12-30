using System.Net;
using CyberAlarm.SyslogRelay.Common.Models;
using CyberAlarm.SyslogRelay.Domain.Direction;
using Microsoft.Extensions.Logging;

namespace CyberAlarm.SyslogRelay.Domain.Pipeline.Stages;

/// <summary>
/// Decides whether each event is uploaded. Parsed events are classified by <see cref="DirectionClassifier"/> (after
/// <see cref="WanLearner"/> has learned from them) and inbound events are checked by <see cref="ReplyDetector"/>, and the
/// status follows: Local is <see cref="ValidationStatus.LocalOnlyEvent"/>, Outbound is
/// <see cref="ValidationStatus.OutboundEvent"/> unless outbound upload is on, an inbound reply is
/// <see cref="ValidationStatus.ReplyPacket"/>, and everything else is <see cref="ValidationStatus.Success"/>.
/// </summary>
internal sealed class ValidationStage(
    PipelineStageServices services,
    WanLearner wanLearner,
    ILogger<ValidationStage> logger,
    ILearnedWanStore? wanStore = null)
    : PipelineStageBase<ParsingStageOutput, ValidationStageOutput>(services, logger)
{
    private readonly PipelineOptions _options = services.Options;
    private readonly ILogger<ValidationStage> _logger = logger;
    private readonly PipelineMetrics _metrics = services.Metrics;
    private readonly int _degreeOfParallelism = services.Options.ValidationDegreeOfParallelism;
    private readonly LocalNetworks _localNetworks = new(services.Options.AdditionalLocalSubnet);
    private readonly WanLearner _wanLearner = wanLearner;
    private readonly DirectionClassifier _classifier = new(new LearnedWanDirection(wanLearner));
    private readonly ILearnedWanStore? _wanStore = wanStore;
    private int _saving;

    protected override int DegreeOfParallelism => _degreeOfParallelism;

    public override async Task StartAsync(CancellationToken cancellationToken)
    {
        await LoadLearnedWansAsync(cancellationToken);
        await base.StartAsync(cancellationToken);

        foreach (var subnet in _localNetworks.Additional)
        {
            _logger.LogDebug("Added additional local subnet '{AdditionalLocalSubnet}' to validation stage.", subnet);
        }

        foreach (var invalid in _localNetworks.Invalid)
        {
            _logger.LogWarning("Additional local subnet '{AdditionalLocalSubnet}' cannot be parsed. Ensure it's in CIDR format, for example: 10.0.0.0/8", invalid);
        }
    }

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        await base.StopAsync(cancellationToken);

        // The final save must run even when shutdown has been requested.
        await SaveLearnedWansAsync(force: true, CancellationToken.None);
    }

    protected override async Task<ValidationStageOutput> ProcessMessageAsync(ParsingStageOutput input, CancellationToken cancellationToken)
    {
        if (input.PatternMatchResult is null)
        {
            return Output(ValidationStatus.UnableToPatternMatch, null);
        }

        if (input.IsIgnored)
        {
            return Output(ValidationStatus.Ignored, null);
        }

        if (input.ParseResult is null)
        {
            return Output(ValidationStatus.UnableToParse, null);
        }

        if (!IsValidIpAddress(input.ParseResult.SourceIp))
        {
            return Output(ValidationStatus.UnableToParse, null);
        }

        if (!string.IsNullOrWhiteSpace(input.ParseResult.DestinationIp) &&
            !IsValidIpAddress(input.ParseResult.DestinationIp))
        {
            return Output(ValidationStatus.UnableToParse, null);
        }

        var enriched = EnrichWithLocalityFlags(input.ParseResult);
        var source = input.SyslogEvent.EventSource.Source;
        var device = input.Device ?? new DeviceIdentity(source, DeviceIdSource.SenderAddress);
        var firewall = new FirewallKey(source, device.DeviceId);

        _wanLearner.Observe(firewall, enriched);
        var decision = _classifier.Classify(enriched, firewall);
        var classified = enriched with { Direction = decision.Direction, DirectionSource = decision.Source };
        _metrics.DirectionDecisions.Add(
            1,
            new KeyValuePair<string, object?>("layer", decision.Layer),
            new KeyValuePair<string, object?>("direction", decision.Direction?.ToString() ?? "Unknown"));

        await SaveLearnedWansAsync(force: false, cancellationToken);

        return Output(Status(classified, decision), classified);

        ValidationStageOutput Output(ValidationStatus validationStatus, ParseResult? parseResult)
        {
            _metrics.ValidationOutcomes.Add(1, new KeyValuePair<string, object?>("outcome", validationStatus.ToString()));
            return new ValidationStageOutput(
                input.SyslogEvent,
                input.PatternMatchResult,
                parseResult,
                new(validationStatus),
                input.Device);
        }
    }

    private ValidationStatus Status(ParseResult classified, DirectionDecision decision)
    {
        switch (decision.Direction)
        {
            case EventDirection.Local:
                return ValidationStatus.LocalOnlyEvent;

            case EventDirection.Outbound:
                return _options.UploadOutboundData ? ValidationStatus.Success : ValidationStatus.OutboundEvent;

            case EventDirection.Inbound when ReplyDetector.Detect(classified, decision) is { } method:
                _metrics.ReplyPackets.Add(1, new KeyValuePair<string, object?>("method", method.ToString()));
                return ValidationStatus.ReplyPacket;

            default:
                return ValidationStatus.Success;
        }
    }

    private async Task LoadLearnedWansAsync(CancellationToken cancellationToken)
    {
        if (_wanStore is null)
        {
            return;
        }

        try
        {
            if (await _wanStore.LoadAsync(cancellationToken) is { } snapshot)
            {
                _wanLearner.Restore(snapshot);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning(ex, "Could not load learned WAN addresses; learning starts again.");
        }
    }

    private async Task SaveLearnedWansAsync(bool force, CancellationToken cancellationToken)
    {
        if (_wanStore is null || Interlocked.Exchange(ref _saving, 1) == 1)
        {
            return;
        }

        try
        {
            if (_wanLearner.TakeSnapshotIfDue(force) is { } snapshot)
            {
                await _wanStore.SaveAsync(snapshot, cancellationToken);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _wanLearner.MarkUnsaved();
            _logger.LogWarning(ex, "Could not save learned WAN addresses; it will be retried.");
        }
        finally
        {
            Volatile.Write(ref _saving, 0);
        }
    }

    private ParseResult EnrichWithLocalityFlags(ParseResult parseResult) =>
        parseResult with
        {
            IsSourceLocal = _localNetworks.IsLocal(parseResult.SourceIp),
            IsDestinationLocal = string.IsNullOrWhiteSpace(parseResult.DestinationIp)
                ? null
                : _localNetworks.IsLocal(parseResult.DestinationIp),
        };

    private static bool IsValidIpAddress(string? ip) =>
        !string.IsNullOrWhiteSpace(ip) && IPAddress.TryParse(ip, out _);
}
