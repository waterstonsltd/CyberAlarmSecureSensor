namespace CyberAlarm.SyslogRelay.Common.Models;

/// <summary>
/// The firewall that logged an event: a serial or host name, where it came from and, when both a serial and a name are
/// logged, the name.
/// </summary>
public sealed record DeviceIdentity(string DeviceId, DeviceIdSource Source, string? DeviceName = null);
