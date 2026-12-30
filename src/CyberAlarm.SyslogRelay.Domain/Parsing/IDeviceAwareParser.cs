using CyberAlarm.SyslogRelay.Common.Models;
using FluentResults;

namespace CyberAlarm.SyslogRelay.Domain.Parsing;

/// <summary>
/// A parser that can report the device fields the product logs on a line (a pattern's <c>deviceIdKeys</c>, or a field a
/// vendor parser reads in code). The device is kept apart from <see cref="ParseResult"/>, which is what is uploaded.
/// </summary>
internal interface IDeviceAwareParser
{
    /// <summary>Gets a value indicating whether the pattern trusts the syslog header host as the device identity.</summary>
    bool UseSyslogHostAsDevice { get; }

    Result<ParseResult> Parse(string log, out DeviceIdentity? device);

    /// <summary>
    /// Reads only the device fields, for lines that are not parsed (ignored or unparsable) but still say which device
    /// logged them.
    /// </summary>
    DeviceIdentity? FindDevice(string log) => null;
}
