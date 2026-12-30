using CyberAlarm.SyslogRelay.Common.Models;

namespace CyberAlarm.SyslogRelay.Domain.Direction;

/// <summary>
/// Layer 2 extension point: the member's own WAN addresses, learned per firewall (story 05a). Returns null when it
/// cannot decide.
/// </summary>
internal interface ILearnedWanDirection
{
    EventDirection? Classify(ParseResult parseResult, FirewallKey? firewall);
}
