using System.Text.RegularExpressions;
using CyberAlarm.SyslogRelay.Common.Models;

namespace CyberAlarm.SyslogRelay.Domain.DeviceIdentification;

/// <summary>
/// Reads the host name from a Sophos UTM syslog header, <c>&lt;pri&gt;yyyy:MM:dd-HH:mm:ss host ulogd[pid]: ...</c>. The
/// timestamp is not one <see cref="SyslogHeader"/> accepts, so it never reads this host. The host is checked as a header
/// host is, and a generic one (<see cref="SyslogHeader.IsGeneric"/>) is not a device.
/// </summary>
internal static partial class SophosUtmHeader
{
    public static DeviceIdentity? FindDevice(string log)
    {
        var match = HeaderRegex().Match(log);
        return match.Success &&
               SyslogHeader.TryNormaliseHost(match.Groups["host"].Value, out var host) &&
               !SyslogHeader.IsGeneric(host)
            ? new(host, DeviceIdSource.SyslogHeader)
            : null;
    }

    [GeneratedRegex(
        @"^(?:\d+\s+)?(?:<\d{1,3}>)?\d{4}:\d{2}:\d{2}-\d{2}:\d{2}:\d{2}\s+(?<host>\S+)\s",
        RegexOptions.CultureInvariant,
        matchTimeoutMilliseconds: 1000)]
    private static partial Regex HeaderRegex();
}
