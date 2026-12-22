using CyberAlarm.SyslogRelay.Common.Models;

namespace CyberAlarm.SyslogRelay.Domain.Direction;

/// <summary>Layer 2 with nothing learned: never decides. The classifier's default when no <see cref="WanLearner"/> is given.</summary>
internal sealed class NoLearnedWans : ILearnedWanDirection
{
    public EventDirection? Classify(ParseResult parseResult, FirewallKey? firewall) => null;
}
