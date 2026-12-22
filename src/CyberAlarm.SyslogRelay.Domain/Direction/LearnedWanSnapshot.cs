namespace CyberAlarm.SyslogRelay.Domain.Direction;

/// <summary>
/// What <see cref="WanLearner"/> keeps across restarts: learned WANs and whether a public translated source was seen, per firewall. Devices are
/// keyed <c>source|deviceId</c> (<see cref="FirewallKey"/>); the source and device ID are also stored in each entry.
/// A file of an older <see cref="Version"/> is discarded and relearned.
/// </summary>
/// <param name="Version">The format version; <see cref="CurrentVersion"/> when written by this relay.</param>
/// <param name="Devices">The firewalls.</param>
internal sealed record LearnedWanSnapshot(int Version, Dictionary<string, LearnedWanSnapshot.Device> Devices)
{
    /// <summary>Version 2: devices scoped by source (version 1, unversioned, keyed them by device ID alone).</summary>
    public const int CurrentVersion = 2;

    public sealed record Device(
        string Source,
        string DeviceId,
        DateTimeOffset LastSeen,
        List<Wan> Wans,
        DateTimeOffset? LastPublicTranslated);

    /// <param name="Address">An IPv4 address, or an IPv6 prefix in CIDR form.</param>
    /// <param name="FirstLearned">When it was learned.</param>
    /// <param name="LastSeen">When it was last seen in traffic.</param>
    /// <param name="Evidence">PeerCount or TranslatedSource.</param>
    public sealed record Wan(string Address, DateTimeOffset FirstLearned, DateTimeOffset LastSeen, string Evidence);
}
