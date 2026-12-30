namespace CyberAlarm.SyslogRelay.Domain.Direction;

/// <summary>
/// The identity <see cref="WanLearner"/> keeps state under: the event source (sender address or file source) and the
/// device ID within it, the same scoping as the upload grouper. A host name shared by two firewalls at different sources
/// gets separate state; a serial number seen at a new source starts learning afresh there.
/// </summary>
/// <param name="Source">The event source.</param>
/// <param name="DeviceId">The device ID within the source.</param>
internal readonly record struct FirewallKey(string Source, string DeviceId)
{
    public override string ToString() => $"{Source}|{DeviceId}";

    /// <summary>Gets a key that cannot collide for two different sources and device IDs, even when they contain <c>|</c>.</summary>
    /// <returns>The key.</returns>
    public string ToUniqueKey() => $"{Source.Length}:{Source}|{DeviceId}";
}
