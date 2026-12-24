using System.Diagnostics.Metrics;
using System.Net;
using System.Net.Sockets;
using CyberAlarm.SyslogRelay.Common.Models;
using CyberAlarm.SyslogRelay.Domain.Pipeline;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using static CyberAlarm.SyslogRelay.Domain.Direction.WanLearningThresholds;

namespace CyberAlarm.SyslogRelay.Domain.Direction;

/// <summary>
/// Learns each firewall's own public (WAN) addresses from its traffic, and whether the firewall faces the internet.
/// <list type="bullet">
/// <item>Peer counting: on public-to-public events each address collects the distinct public addresses it talks to over
/// a rolling <see cref="PeerWindow"/>. An address is learned as soon as it reaches the threshold
/// (<see cref="RelativeShare"/> of the busiest address, at least <see cref="RelativeMinimumPeers"/>, or
/// <see cref="AbsoluteFloor"/>). Peers that are already learned WANs do not count, so a scanner sweeping the member's
/// address block is not learned.</item>
/// <item>Translated source: a public translated source on an event from a local address is a WAN by definition.</item>
/// <item>Addresses in <c>AdditionalLocalSubnet</c> count as local, so they are never learned as WANs; learning itself
/// stays on.</item>
/// <item>A WAN is kept for <see cref="Retention"/> after it was last seen. IPv6 WANs are /64 prefixes.</item>
/// <item><c>AdditionalWanAddresses</c> are WANs of every firewall, and when any are configured every firewall is
/// internet-facing.</item>
/// <item>A firewall not seen for <see cref="Retention"/> is retired; at most <see cref="MaxDevices"/> are kept.</item>
/// </list>
/// Everything is per firewall (<see cref="FirewallKey"/>: event source and device ID), so a collector's firewalls each
/// have their own WANs, and two firewalls with the same host name at different sources do not share them.
/// </summary>
internal sealed class WanLearner
{
    private readonly Lock _lock = new();
    private readonly Dictionary<FirewallKey, DeviceState> _devices = [];
    private readonly LocalNetworks _localNetworks;
    private readonly IReadOnlyList<IPNetwork> _additionalWans;
    private readonly TimeProvider _timeProvider;
    private readonly ILogger<WanLearner> _logger;
    private readonly Counter<long>? _promotions;
    private readonly Counter<long>? _retirements;
    private DateTimeOffset _nextMaintenance;
    private long _nextSaveTicks;
    private volatile bool _dirty;

    public WanLearner(
        IOptions<PipelineOptions> pipelineOptions,
        IOptions<RelayOptions> relayOptions,
        TimeProvider timeProvider,
        PipelineMetrics? metrics,
        ILogger<WanLearner> logger)
    {
        _localNetworks = new LocalNetworks(pipelineOptions.Value.AdditionalLocalSubnet);
        _additionalWans = LocalNetworks.ParseList(relayOptions.Value.AdditionalWanAddresses, out var invalid);
        _timeProvider = timeProvider;
        _logger = logger;
        _promotions = metrics?.WanPromotions;
        _retirements = metrics?.WanRetirements;
        metrics?.RegisterLearnedWans(CountLearnedWans, CountFirewallsByRole);

        if (invalid.Count > 0)
        {
            _logger.LogWarning("AdditionalWanAddresses entries are not valid addresses or CIDR ranges and are ignored: {Invalid}", string.Join(", ", invalid));
        }

        var now = timeProvider.GetUtcNow();
        _nextMaintenance = now + MaintenanceInterval;
        _nextSaveTicks = (now + SaveInterval).UtcTicks;
    }

    private enum AddressKind
    {
        None,
        Local,
        Public,
    }

    /// <summary>Learns from one parsed event of the given firewall.</summary>
    /// <param name="firewall">The firewall's identity.</param>
    /// <param name="parseResult">The event.</param>
    public void Observe(FirewallKey firewall, ParseResult parseResult)
    {
        ArgumentNullException.ThrowIfNull(parseResult);
        var now = _timeProvider.GetUtcNow();

        var translated = Classify(parseResult.TranslatedSourceIp);
        var source = Classify(parseResult.SourceIp);
        var destination = Classify(parseResult.DestinationIp);

        lock (_lock)
        {
            var state = GetState(firewall, now);
            if (now - state.LastSeen >= MaintenanceInterval)
            {
                state.LastSeen = now;
                _dirty = true;
            }

            // Only a translated source on a local-source event is source NAT; elsewhere the field is not a WAN of this firewall.
            if (translated.Kind == AddressKind.Public && source.Kind == AddressKind.Local)
            {
                state.LastPublicTranslated = now;
                Learn(firewall, state, translated.Key!, now, "TranslatedSource");
            }

            Touch(state, source.Key, now);
            Touch(state, destination.Key, now);

            if (source.Kind == AddressKind.Public && destination.Kind == AddressKind.Public && source.Key != destination.Key)
            {
                AddPeer(firewall, state, source.Key!, destination.Key!, contacted: true, now);
                AddPeer(firewall, state, destination.Key!, source.Key!, contacted: false, now);
            }

            if (now >= _nextMaintenance)
            {
                MaintainLocked(now);
            }
        }
    }

    /// <summary>Whether an address is one of the firewall's WANs (learned, or in <c>AdditionalWanAddresses</c>).</summary>
    /// <param name="firewall">The firewall's identity.</param>
    /// <param name="ip">The address.</param>
    /// <returns>True when it is a WAN.</returns>
    public bool IsWanAddress(FirewallKey firewall, string? ip)
    {
        if (string.IsNullOrWhiteSpace(ip) || !IPAddress.TryParse(ip, out var address))
        {
            return false;
        }

        if (_additionalWans.Any(network => network.Contains(address)))
        {
            return true;
        }

        lock (_lock)
        {
            return _devices.TryGetValue(firewall, out var state) && state.Wans.ContainsKey(Key(address));
        }
    }

    public FirewallRole GetRole(FirewallKey firewall)
    {
        lock (_lock)
        {
            return _devices.TryGetValue(firewall, out var state) ? Role(state, _timeProvider.GetUtcNow()) : FirewallRole.Unknown;
        }
    }

    /// <summary>The firewall's learned WANs: IPv4 addresses and IPv6 /64 prefixes.</summary>
    /// <param name="firewall">The firewall's identity.</param>
    /// <returns>The WANs, in no particular order.</returns>
    public IReadOnlyCollection<string> GetLearnedWans(FirewallKey firewall)
    {
        lock (_lock)
        {
            return _devices.TryGetValue(firewall, out var state) ? [.. state.Wans.Keys] : [];
        }
    }

    public IReadOnlyCollection<FirewallKey> GetDevices()
    {
        lock (_lock)
        {
            return [.. _devices.Keys];
        }
    }

    /// <summary>Prunes expired peers and evidence, retires WANs and firewalls not seen within the retention period and logs role changes.</summary>
    public void Maintain()
    {
        lock (_lock)
        {
            MaintainLocked(_timeProvider.GetUtcNow());
        }
    }

    /// <summary>Returns a snapshot to save when learned WANs changed and a save is due, otherwise null.</summary>
    /// <param name="force">Return a snapshot whenever something changed, whether or not a save is due.</param>
    /// <returns>The snapshot, or null.</returns>
    public LearnedWanSnapshot? TakeSnapshotIfDue(bool force = false)
    {
        // Checked without the lock, because this runs for every event and almost always has nothing to save.
        if (!force && (!_dirty || _timeProvider.GetUtcNow().UtcTicks < Interlocked.Read(ref _nextSaveTicks)))
        {
            return null;
        }

        lock (_lock)
        {
            var now = _timeProvider.GetUtcNow();
            if (!_dirty || (!force && now.UtcTicks < _nextSaveTicks))
            {
                return null;
            }

            _dirty = false;
            Interlocked.Exchange(ref _nextSaveTicks, (now + SaveInterval).UtcTicks);
            return new(LearnedWanSnapshot.CurrentVersion, _devices.ToDictionary(
                d => d.Key.ToUniqueKey(),
                d => new LearnedWanSnapshot.Device(
                    d.Key.Source,
                    d.Key.DeviceId,
                    d.Value.LastSeen,
                    [.. d.Value.Wans.Select(w => new LearnedWanSnapshot.Wan(w.Key, w.Value.FirstLearned, w.Value.LastSeen, w.Value.Evidence))],
                    d.Value.LastPublicTranslated),
                StringComparer.Ordinal));
        }
    }

    /// <summary>Marks the state as unsaved again, so a save that failed is retried.</summary>
    public void MarkUnsaved()
    {
        lock (_lock)
        {
            _dirty = true;
            Interlocked.Exchange(ref _nextSaveTicks, (_timeProvider.GetUtcNow() + SaveRetryInterval).UtcTicks);
        }
    }

    public void Restore(LearnedWanSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        if (snapshot.Version != LearnedWanSnapshot.CurrentVersion)
        {
            // Older files keyed firewalls by device ID alone, so state may be shared between firewalls: relearn.
            _logger.LogInformation(
                "Discarded learned WANs saved in format version {Version}; they will be relearned (current version {CurrentVersion}).",
                snapshot.Version,
                LearnedWanSnapshot.CurrentVersion);
            return;
        }

        lock (_lock)
        {
            var now = _timeProvider.GetUtcNow();
            foreach (var device in snapshot.Devices.Values)
            {
                if (device.Source is null || device.DeviceId is null)
                {
                    continue;
                }

                var state = GetState(new FirewallKey(device.Source, device.DeviceId), now);
                state.LastSeen = device.LastSeen;
                state.LastPublicTranslated = device.LastPublicTranslated;
                foreach (var wan in device.Wans ?? [])
                {
                    state.Wans[wan.Address] = new(wan.FirstLearned, wan.LastSeen, wan.Evidence);
                }
            }

            MaintainLocked(now);
            _logger.LogInformation(
                "Loaded {WanCount} learned WAN addresses for {DeviceCount} firewalls.",
                _devices.Values.Sum(d => d.Wans.Count),
                _devices.Count);
        }
    }

    private static string Key(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        return address.AddressFamily == AddressFamily.InterNetworkV6
            ? new IPNetwork(address, Ipv6PrefixLength).ToString()
            : address.ToString();
    }

    private FirewallRole Role(DeviceState state, DateTimeOffset now)
    {
        var cutoff = now - Retention;
        return _additionalWans.Count > 0 ||
               state.Wans.Values.Any(w => w.LastSeen >= cutoff) ||
               state.LastPublicTranslated >= cutoff
            ? FirewallRole.InternetFacing
            : FirewallRole.Unknown;
    }

    private (AddressKind Kind, string? Key) Classify(string? ip)
    {
        if (string.IsNullOrWhiteSpace(ip) || !IPAddress.TryParse(ip, out var address))
        {
            return (AddressKind.None, null);
        }

        if (DirectionClassifier.IsNonRoutable(ip))
        {
            return (AddressKind.None, null);
        }

        return _localNetworks.IsLocal(address) ? (AddressKind.Local, null) : (AddressKind.Public, Key(address));
    }

    private DeviceState GetState(FirewallKey firewall, DateTimeOffset now)
    {
        if (!_devices.TryGetValue(firewall, out var state))
        {
            if (_devices.Count >= MaxDevices)
            {
                RetireLeastRecentlySeen();
            }

            state = new DeviceState { LastSeen = now };
            _devices[firewall] = state;
            _dirty = true;
        }

        return state;
    }

    private void RetireLeastRecentlySeen()
    {
        var retire = _devices.OrderBy(d => d.Value.LastSeen).Take(Math.Max(1, MaxDevices / 10)).Select(d => d.Key).ToList();
        foreach (var key in retire)
        {
            _devices.Remove(key);
        }

        _dirty = true;
        _logger.LogWarning("Tracking the most firewalls allowed ({MaxDevices}); retired the {Count} least recently seen.", MaxDevices, retire.Count);
    }

    private void Touch(DeviceState state, string? key, DateTimeOffset now)
    {
        if (key is not null && state.Wans.TryGetValue(key, out var wan) && now - wan.LastSeen >= MaintenanceInterval)
        {
            state.Wans[key] = wan with { LastSeen = now };
            _dirty = true;
        }
    }

    private void AddPeer(FirewallKey firewall, DeviceState state, string key, string peer, bool contacted, DateTimeOffset now)
    {
        if (!state.Candidates.TryGetValue(key, out var candidate))
        {
            if (state.Candidates.Count >= MaxCandidatesPerDevice)
            {
                DropLeastConnected(state);
            }

            candidate = new Candidate();
            state.Candidates[key] = candidate;
        }

        var peers = contacted ? candidate.Contacted : candidate.ContactedBy;
        if (peers.Count < MaxPeersPerCandidate || peers.ContainsKey(peer))
        {
            peers[peer] = now;
        }

        state.BusiestPeerCount = Math.Max(state.BusiestPeerCount, candidate.ContactedBy.Count + candidate.Contacted.Count);

        if (!state.Wans.ContainsKey(key) && Qualifies(state, candidate))
        {
            Learn(firewall, state, key, now, "PeerCount");
        }
    }

    private static bool Qualifies(DeviceState state, Candidate candidate)
    {
        var threshold = Math.Min(AbsoluteFloor, Math.Max(RelativeMinimumPeers, (int)Math.Ceiling(RelativeShare * state.BusiestPeerCount)));
        var upperBound = candidate.ContactedBy.Count + candidate.Contacted.Count;
        if (upperBound < threshold || upperBound < candidate.NextCheckAt)
        {
            return false;
        }

        // Re-count only when the candidate has grown, so a busy address that does not qualify stays cheap.
        candidate.NextCheckAt = upperBound + Math.Max(1, upperBound / 10);

        var contactedBy = candidate.ContactedBy.Keys.Where(p => !state.Wans.ContainsKey(p)).ToHashSet(StringComparer.Ordinal);
        if (contactedBy.Count >= MinimumInboundPeersForOutboundCount)
        {
            contactedBy.UnionWith(candidate.Contacted.Keys.Where(p => !state.Wans.ContainsKey(p)));
        }

        return contactedBy.Count >= threshold;
    }

    private void Learn(FirewallKey firewall, DeviceState state, string key, DateTimeOffset now, string evidence)
    {
        if (state.Wans.TryGetValue(key, out var existing))
        {
            state.Wans[key] = existing with { LastSeen = now };
            _dirty = true;
            return;
        }

        state.Wans[key] = new(now, now, evidence);
        _dirty = true;
        _promotions?.Add(1, new KeyValuePair<string, object?>("evidence", evidence));
        _logger.LogInformation(
            "Learned {Address} as a WAN address of firewall {Firewall} ({Evidence}); its traffic is now treated as the firewall's own internet side, so connections from it are outbound and connections to it are inbound. If it is an internal address with a public range, add the range to AdditionalLocalSubnet. The firewall now has {WanCount} learned WANs.",
            key,
            firewall,
            evidence,
            state.Wans.Count);
    }

    private static void DropLeastConnected(DeviceState state)
    {
        foreach (var key in state.Candidates
                     .Where(c => !state.Wans.ContainsKey(c.Key))
                     .OrderBy(c => c.Value.ContactedBy.Count + c.Value.Contacted.Count)
                     .Take(MaxCandidatesPerDevice / 10)
                     .Select(c => c.Key)
                     .ToList())
        {
            state.Candidates.Remove(key);
        }
    }

    private void MaintainLocked(DateTimeOffset now)
    {
        _nextMaintenance = now + MaintenanceInterval;
        var peerCutoff = now - PeerWindow;
        var retentionCutoff = now - Retention;

        foreach (var (firewall, state) in _devices.ToList())
        {
            if (state.LastSeen < retentionCutoff)
            {
                _devices.Remove(firewall);
                _dirty = true;
                _logger.LogDebug("Retired firewall {Firewall}: not seen since {LastSeen:u}.", firewall, state.LastSeen);
                continue;
            }

            var busiest = 0;
            foreach (var (key, candidate) in state.Candidates.ToList())
            {
                Prune(candidate.ContactedBy, peerCutoff);
                Prune(candidate.Contacted, peerCutoff);
                var count = candidate.ContactedBy.Count + candidate.Contacted.Count;
                if (count == 0)
                {
                    state.Candidates.Remove(key);
                }

                candidate.NextCheckAt = 0;
                busiest = Math.Max(busiest, count);
            }

            state.BusiestPeerCount = busiest;

            foreach (var (key, wan) in state.Wans.Where(w => w.Value.LastSeen < retentionCutoff).ToList())
            {
                state.Wans.Remove(key);
                _dirty = true;
                _retirements?.Add(1);
                _logger.LogDebug("Retired WAN {Address} for firewall {Firewall}: not seen since {LastSeen:u}.", key, firewall, wan.LastSeen);
            }

            var role = Role(state, now);
            if (role != state.LastLoggedRole)
            {
                _logger.LogDebug("Firewall {Firewall} role is now {Role} ({WanCount} learned WANs).", firewall, role, state.Wans.Count);
                state.LastLoggedRole = role;
            }
        }
    }

    private static void Prune(Dictionary<string, DateTimeOffset> peers, DateTimeOffset cutoff)
    {
        foreach (var peer in peers.Where(p => p.Value < cutoff).Select(p => p.Key).ToList())
        {
            peers.Remove(peer);
        }
    }

    private int CountLearnedWans()
    {
        lock (_lock)
        {
            return _devices.Values.Sum(d => d.Wans.Count);
        }
    }

    private IEnumerable<(FirewallRole Role, int Count)> CountFirewallsByRole()
    {
        lock (_lock)
        {
            var now = _timeProvider.GetUtcNow();
            return [.. _devices.Values.GroupBy(d => Role(d, now)).Select(g => (g.Key, g.Count()))];
        }
    }

    private sealed record LearnedWan(DateTimeOffset FirstLearned, DateTimeOffset LastSeen, string Evidence);

    private sealed class Candidate
    {
        /// <summary>Gets the public hosts that contacted this address, with when they were last seen.</summary>
        public Dictionary<string, DateTimeOffset> ContactedBy { get; } = new(StringComparer.Ordinal);

        /// <summary>Gets the public hosts this address contacted, with when they were last seen.</summary>
        public Dictionary<string, DateTimeOffset> Contacted { get; } = new(StringComparer.Ordinal);

        public int NextCheckAt { get; set; }
    }

    private sealed class DeviceState
    {
        public Dictionary<string, Candidate> Candidates { get; } = new(StringComparer.Ordinal);

        public Dictionary<string, LearnedWan> Wans { get; } = new(StringComparer.Ordinal);

        public int BusiestPeerCount { get; set; }

        public DateTimeOffset LastSeen { get; set; }

        public DateTimeOffset? LastPublicTranslated { get; set; }

        public FirewallRole LastLoggedRole { get; set; }
    }
}
