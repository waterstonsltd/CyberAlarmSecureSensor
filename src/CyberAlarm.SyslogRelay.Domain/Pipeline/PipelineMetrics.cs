using System.Diagnostics;
using System.Diagnostics.Metrics;

namespace CyberAlarm.SyslogRelay.Domain.Pipeline;

internal sealed class PipelineMetrics
{
    public const string MeterName = "CyberAlarm.SyslogRelay.Pipeline";

    private readonly Meter _meter;

    public PipelineMetrics(IMeterFactory meterFactory)
    {
        _meter = meterFactory.Create(MeterName);

        ProcessingDuration = _meter.CreateHistogram<double>(
            "pipeline.stage.processing_duration",
            unit: "ms",
            description: "Time spent processing a single item in a pipeline stage, including enqueue to the next stage.");

        ItemsProcessed = _meter.CreateCounter<long>(
            "pipeline.stage.items_processed",
            description: "Number of items processed by a pipeline stage.");

        ValidationOutcomes = _meter.CreateCounter<long>(
            "pipeline.validation.outcomes",
            description: "Number of events classified by validation outcome (Success, UnableToPatternMatch, UnableToParse, LocalOnlyEvent, OutboundEvent).");

        BufferFlushes = _meter.CreateCounter<long>(
            "pipeline.buffer.flushes",
            description: "Number of times the persistence buffer has been flushed, tagged by the reason that triggered the flush.");

        BufferFlushSize = _meter.CreateHistogram<int>(
            "pipeline.buffer.flush_size",
            unit: "{events}",
            description: "Number of events written to disk in a single buffer flush.");

        PatternMatches = _meter.CreateCounter<long>(
            "pipeline.pattern_matching.matches",
            description: "Number of events matched to a pattern, tagged by pattern name.");

        DirectionDecisions = _meter.CreateCounter<long>(
            "pipeline.direction.decisions",
            description: "Number of parsed events classified by direction, tagged by the deciding layer (0, 1, 2, 4) and the direction (Inbound, Outbound, Local, Unknown).");

        ReplyPackets = _meter.CreateCounter<long>(
            "pipeline.direction.reply_packets",
            description: "Number of inbound events detected as replies, tagged by method (TcpFlags, PortPattern).");

        WanPromotions = _meter.CreateCounter<long>(
            "pipeline.direction.wan_promotions",
            description: "Number of addresses learned as a firewall's WAN, tagged by evidence (PeerCount, TranslatedSource).");

        WanRetirements = _meter.CreateCounter<long>(
            "pipeline.direction.wan_retirements",
            description: "Number of learned WAN addresses retired after the retention period.");
    }

    public Histogram<double> ProcessingDuration { get; }

    public Counter<long> ItemsProcessed { get; }

    public Counter<long> ValidationOutcomes { get; }

    public Counter<long> BufferFlushes { get; }

    public Histogram<int> BufferFlushSize { get; }

    public Counter<long> PatternMatches { get; }

    public Counter<long> DirectionDecisions { get; }

    public Counter<long> ReplyPackets { get; }

    public Counter<long> WanPromotions { get; }

    public Counter<long> WanRetirements { get; }

    /// <summary>Gauges for learned WANs across all firewalls and firewalls by role. No device IDs or addresses in tags.</summary>
    /// <param name="getLearnedWanCount">Returns the number of learned WANs.</param>
    /// <param name="getFirewallsByRole">Returns the number of firewalls per role.</param>
    public void RegisterLearnedWans(Func<int> getLearnedWanCount, Func<IEnumerable<(Direction.FirewallRole Role, int Count)>> getFirewallsByRole)
    {
        _meter.CreateObservableGauge(
            "pipeline.direction.learned_wans",
            () => getLearnedWanCount(),
            unit: "{addresses}",
            description: "Number of learned WAN addresses and IPv6 prefixes across all firewalls.");

        _meter.CreateObservableGauge(
            "pipeline.direction.firewalls",
            () => getFirewallsByRole().Select(r => new Measurement<int>(r.Count, new TagList { { "role", r.Role.ToString() } })),
            unit: "{firewalls}",
            description: "Number of firewalls the relay has seen, tagged by role (Unknown, InternetFacing).");
    }

    public void RegisterChannelDepth(string stageName, Func<int> getCount)
    {
        _meter.CreateObservableGauge(
            "pipeline.channel.pending_items",
            () => new Measurement<int>(getCount(), new TagList { { "stage", stageName } }),
            unit: "{items}",
            description: "Number of items currently waiting in a pipeline stage's input channel.");
    }
}
