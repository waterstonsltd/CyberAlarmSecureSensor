using CyberAlarm.SyslogRelay.Common.Models;

namespace CyberAlarm.SyslogRelay.Domain.DeviceIdentification;

/// <summary>
/// Decides which firewall logged a line, once per event, in this order:
/// <list type="number">
/// <item>a device field the product defines, found by the parser (<see cref="DeviceIdSource.DeviceField"/>), when its
/// value is usable: not blank, at most <see cref="MaxDeviceIdLength"/> characters and free of control characters;</item>
/// <item>the syslog header host (<see cref="DeviceIdSource.SyslogHeader"/>): on parsed lines unless it is generic (an
/// address or <c>localhost</c>), and on any line, generic or not, when the pattern sets <c>useSyslogHostAsDevice</c>;</item>
/// <item>the sender address (<see cref="DeviceIdSource.SenderAddress"/>).</item>
/// </list>
/// </summary>
internal static class DeviceIdentityResolver
{
    /// <summary>Longest device ID or name taken from a log line; the same limit as a header host.</summary>
    public const int MaxDeviceIdLength = 255;

    /// <param name="syslogEvent">The line as received.</param>
    /// <param name="parserDevice">The device fields the parser found, if any.</param>
    /// <param name="parsed">Whether the line parsed. Unmatched, ignored and unparsed lines use the header only when the
    /// pattern trusts it.</param>
    /// <param name="useSyslogHostAsDevice">The pattern's <c>useSyslogHostAsDevice</c>.</param>
    /// <returns>The firewall's identity; never null.</returns>
    public static DeviceIdentity Resolve(SyslogEvent syslogEvent, DeviceIdentity? parserDevice, bool parsed, bool useSyslogHostAsDevice)
    {
        ArgumentNullException.ThrowIfNull(syslogEvent);

        // The value comes straight from the log line and is uploaded and logged, so it is checked like a header host.
        if (parserDevice is not null && IsUsable(parserDevice.DeviceId))
        {
            return parserDevice.DeviceName is null || IsUsable(parserDevice.DeviceName)
                ? parserDevice
                : parserDevice with { DeviceName = null };
        }

        if ((parsed || useSyslogHostAsDevice) &&
            SyslogHeader.TryGetHost(syslogEvent.RawData, out var host) &&
            (useSyslogHostAsDevice || !SyslogHeader.IsGeneric(host)))
        {
            return new(host, DeviceIdSource.SyslogHeader);
        }

        return new(syslogEvent.EventSource.Source, DeviceIdSource.SenderAddress);
    }

    private static bool IsUsable(string? value) =>
        !string.IsNullOrWhiteSpace(value) && value.Length <= MaxDeviceIdLength && !value.Any(char.IsControl);
}
