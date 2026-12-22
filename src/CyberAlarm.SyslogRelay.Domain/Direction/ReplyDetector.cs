using System.Collections.Frozen;
using CyberAlarm.SyslogRelay.Common.Models;

namespace CyberAlarm.SyslogRelay.Domain.Direction;

/// <summary>
/// Reply detection: a filter that runs after <see cref="DirectionClassifier"/> on every event classified
/// <see cref="EventDirection.Inbound"/>, whichever layer decided it. A reply keeps its direction and source; only its
/// validation status changes (<see cref="ValidationStatus.ReplyPacket"/>). TCP flags apply whatever decided the
/// direction; the port pattern whenever the relay inferred it (learned WANs, the address test, or nothing), but not when
/// the firewall stated it.
/// </summary>
internal static class ReplyDetector
{
    /// <summary>
    /// Lowest destination port the port pattern treats as a client's ephemeral port. Client operating systems pick
    /// ephemeral ports from 32768 upwards, and services members expose sit below it (3389, 5900, 8443), so a scan sent
    /// from a well-known source port to one of those services is not mistaken for a reply.
    /// </summary>
    public const int FirstEphemeralPort = 32768;

    /// <summary>Source ports of services members connect out to; a packet from one of these to an ephemeral port is a reply.</summary>
    public static readonly FrozenSet<int> WellKnownServicePorts =
        new[] { 25, 53, 80, 110, 123, 143, 443, 465, 587, 853, 993, 8080, 8443 }.ToFrozenSet();

    public static ReplyMethod? Detect(ParseResult parseResult, DirectionDecision decision)
    {
        ArgumentNullException.ThrowIfNull(parseResult);
        ArgumentNullException.ThrowIfNull(decision);

        if (decision.Direction != EventDirection.Inbound)
        {
            return null;
        }

        return parseResult.IsConnectionStart switch
        {
            false => ReplyMethod.TcpFlags,
            true => null,
            null when UsesPortPattern(decision.Source) &&
                      parseResult.SourcePort is { } sourcePort && WellKnownServicePorts.Contains(sourcePort) &&
                      parseResult.DestinationPort >= FirstEphemeralPort => ReplyMethod.PortPattern,
            _ => null,
        };
    }

    // The port pattern is a guess for directions the relay inferred (layers 2 and 4). When the firewall states the
    // direction it logged a session, so a session from a well-known port to a high port (a port forward, for example)
    // is a real connection.
    private static bool UsesPortPattern(DirectionSource? source) =>
        source is not DirectionSource.Stated;
}
