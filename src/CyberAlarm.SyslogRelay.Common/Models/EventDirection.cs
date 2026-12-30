using System.Text.Json.Serialization;

namespace CyberAlarm.SyslogRelay.Common.Models;

/// <summary>
/// Direction of an event relative to the member's network. Unknown is represented by a null value, which is not uploaded.
/// </summary>
[JsonConverter(typeof(JsonStringEnumConverter<EventDirection>))]
public enum EventDirection
{
    /// <summary>From the internet towards the member's network.</summary>
    Inbound,

    /// <summary>From the member's network, or the firewall itself, towards the internet.</summary>
    Outbound,

    /// <summary>Between local addresses, or involving a non-routable address.</summary>
    Local,
}
