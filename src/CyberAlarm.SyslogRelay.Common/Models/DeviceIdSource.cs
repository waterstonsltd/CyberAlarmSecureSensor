using System.Text.Json.Serialization;

namespace CyberAlarm.SyslogRelay.Common.Models;

/// <summary>
/// Where the identity of the firewall that logged an event came from.
/// </summary>
[JsonConverter(typeof(JsonStringEnumConverter<DeviceIdSource>))]
public enum DeviceIdSource
{
    /// <summary>A device field the product defines (a pattern's <c>deviceIdKeys</c>, or set by a vendor parser).</summary>
    DeviceField,

    /// <summary>The host field of the syslog header (RFC 3164 or RFC 5424).</summary>
    SyslogHeader,

    /// <summary>The address the line was received from.</summary>
    SenderAddress,
}
