using System.Net;
using CyberAlarm.SyslogRelay.Common.Models;

namespace CyberAlarm.SyslogRelay.Domain.Direction;

/// <summary>
/// Decides an event's direction from the first layer that can:
/// 0 non-routable or both addresses local (<see cref="DirectionSource.LocalNetwork"/>), 1 the direction the firewall
/// states (<see cref="DirectionSource.Stated"/>), 2 learned WANs (<see cref="DirectionSource.LearnedWan"/>, story 05a),
/// 4 the address test (<see cref="DirectionSource.AddressTest"/>). Reply detection is not a layer: it runs afterwards on
/// inbound events (<see cref="ReplyDetector"/>).
/// </summary>
/// <remarks>
/// Reads the locality flags <c>ValidationStage</c> sets, so the definition of local is unchanged.
/// A stated inbound direction from a local source to a public destination is ignored in favour of the address test.
/// </remarks>
internal sealed class DirectionClassifier(ILearnedWanDirection learnedWans)
{
    public const int LocalNetworkLayer = 0;
    public const int StatedLayer = 1;
    public const int LearnedWanLayer = 2;
    public const int AddressTestLayer = 4;

    // Decision 13. Only the limited broadcast counts as broadcast.
    private static readonly IPNetwork[] NonRoutableNetworks =
    [
        IPNetwork.Parse("0.0.0.0/8"),
        IPNetwork.Parse("127.0.0.0/8"),
        IPNetwork.Parse("224.0.0.0/4"),
        IPNetwork.Parse("255.255.255.255/32"),
        IPNetwork.Parse("::/128"),
        IPNetwork.Parse("::1/128"),
        IPNetwork.Parse("ff00::/8"),
    ];

    private readonly ILearnedWanDirection _learnedWans = learnedWans;

    public DirectionClassifier()
        : this(new NoLearnedWans())
    {
    }

    /// <summary>Classifies one event.</summary>
    /// <param name="parseResult">The event, with <see cref="ParseResult.IsSourceLocal"/> and
    /// <see cref="ParseResult.IsDestinationLocal"/> set.</param>
    /// <param name="firewall">The firewall that logged it, for layer 2.</param>
    /// <returns>The direction, its source and the deciding layer.</returns>
    public DirectionDecision Classify(ParseResult parseResult, FirewallKey? firewall = null)
    {
        ArgumentNullException.ThrowIfNull(parseResult);

        if (IsNonRoutable(parseResult.SourceIp) || IsNonRoutable(parseResult.DestinationIp) ||
            (parseResult.IsSourceLocal == true && parseResult.IsDestinationLocal == true))
        {
            return new(EventDirection.Local, DirectionSource.LocalNetwork, LocalNetworkLayer);
        }

        if (parseResult.DirectionSource == DirectionSource.Stated && parseResult.Direction is { } stated &&
            !(stated == EventDirection.Inbound && parseResult.IsSourceLocal == true && parseResult.IsDestinationLocal == false))
        {
            return new(stated, DirectionSource.Stated, StatedLayer);
        }

        if (_learnedWans.Classify(parseResult, firewall) is { } learned)
        {
            return new(learned, DirectionSource.LearnedWan, LearnedWanLayer);
        }

        return (parseResult.IsSourceLocal, parseResult.IsDestinationLocal) switch
        {
            (true, false) => new(EventDirection.Outbound, DirectionSource.AddressTest, AddressTestLayer),
            (false, true) => new(EventDirection.Inbound, DirectionSource.AddressTest, AddressTestLayer),
            _ => DirectionDecision.Unknown,
        };
    }

    internal static bool IsNonRoutable(string? ip) =>
        !string.IsNullOrWhiteSpace(ip) &&
        IPAddress.TryParse(ip, out var address) &&
        NonRoutableNetworks.Any(network => network.Contains(address));
}
