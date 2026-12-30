namespace CyberAlarm.SyslogRelay.Domain.Direction;

/// <summary>The thresholds <see cref="WanLearner"/> uses. Constants, not settings: members should need no configuration.</summary>
internal static class WanLearningThresholds
{
    /// <summary>A candidate qualifies at this share of the busiest address's distinct public peers...</summary>
    public const double RelativeShare = 0.15;

    /// <summary>...but never on fewer peers than this, so a quiet firewall's scanners do not qualify...</summary>
    public const int RelativeMinimumPeers = 10;

    /// <summary>...or at this many distinct public peers, whatever the busiest has: catches backup links.</summary>
    public const int AbsoluteFloor = 50;

    /// <summary>
    /// Peers that contacted the candidate count towards the thresholds on their own. Peers the candidate contacted
    /// count only when at least this many public hosts also contacted it, so a scanner sweeping the member's address
    /// block is not mistaken for a WAN.
    /// </summary>
    public const int MinimumInboundPeersForOutboundCount = 3;

    /// <summary>IPv6 WANs are learned as prefixes of this length, not single addresses.</summary>
    public const int Ipv6PrefixLength = 64;

    /// <summary>Most candidate addresses tracked per firewall; the least-connected are dropped first.</summary>
    public const int MaxCandidatesPerDevice = 20_000;

    /// <summary>Most peers remembered per candidate, each way. Enough to cross any threshold.</summary>
    public const int MaxPeersPerCandidate = 2_000;

    /// <summary>Most firewalls tracked; the least recently seen are retired first when a new one would exceed it.</summary>
    public const int MaxDevices = 10_000;

    /// <summary>Peers count for this long after they were last seen (the rolling window).</summary>
    public static readonly TimeSpan PeerWindow = TimeSpan.FromHours(24);

    /// <summary>
    /// A learned WAN is kept this long after it was last seen, so last failover's backup link is still known. A firewall
    /// that sends nothing expires after the same period.
    /// </summary>
    public static readonly TimeSpan Retention = TimeSpan.FromDays(90);

    /// <summary>How often expired peers are pruned, WANs retired and roles recalculated.</summary>
    public static readonly TimeSpan MaintenanceInterval = TimeSpan.FromMinutes(1);

    /// <summary>How often learned WANs are saved to disk when they have changed.</summary>
    public static readonly TimeSpan SaveInterval = TimeSpan.FromMinutes(5);

    /// <summary>How long to wait before retrying a save that failed.</summary>
    public static readonly TimeSpan SaveRetryInterval = TimeSpan.FromMinutes(1);
}
