using CyberAlarm.SyslogRelay.Common.Models;

namespace CyberAlarm.SyslogRelay.Domain.Direction;

/// <summary>
/// Layer 2: on a public-to-public event, a source that is one of the firewall's learned WANs means outbound, and a
/// destination that is one means inbound. Anything else is left to the address test.
/// </summary>
internal sealed class LearnedWanDirection(WanLearner learner) : ILearnedWanDirection
{
    public EventDirection? Classify(ParseResult parseResult, FirewallKey? firewall)
    {
        if (firewall is not { } key || parseResult.IsSourceLocal != false || parseResult.IsDestinationLocal != false)
        {
            return null;
        }

        return (learner.IsWanAddress(key, parseResult.SourceIp), learner.IsWanAddress(key, parseResult.DestinationIp)) switch
        {
            (true, false) => EventDirection.Outbound,
            (false, true) => EventDirection.Inbound,
            _ => null,
        };
    }
}
