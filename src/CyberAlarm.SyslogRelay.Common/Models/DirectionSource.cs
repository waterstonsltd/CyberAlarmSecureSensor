using System.Text.Json.Serialization;

namespace CyberAlarm.SyslogRelay.Common.Models;

/// <summary>
/// The classifier layer that decided an event's <see cref="EventDirection"/>.
/// </summary>
[JsonConverter(typeof(JsonStringEnumConverter<DirectionSource>))]
public enum DirectionSource
{
    /// <summary>Layer 1: the firewall logged the direction (a pattern's <c>directionRules</c>).</summary>
    Stated,

    /// <summary>Layer 0: a non-routable address, or both addresses local.</summary>
    LocalNetwork,

    /// <summary>Layer 2: the member's own WAN addresses, learned per firewall (story 05a).</summary>
    LearnedWan,

    /// <summary>Layer 4: the address test (local to public is outbound, public to local is inbound).</summary>
    AddressTest,
}
