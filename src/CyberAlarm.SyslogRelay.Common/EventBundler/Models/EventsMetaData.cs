using System.Text.Json.Serialization;

namespace CyberAlarm.SyslogRelay.Common.EventBundler.Models;

/// <summary>
/// Counters and identity for one uploaded file. The fields after <see cref="IgnoredEvents"/> are omitted when empty, so a
/// file with no device and no inbound or reply events serialises exactly as before they were added.
/// </summary>
/// <param name="IngestionMethod">How the lines arrived (udp, tcp, tls, file).</param>
/// <param name="Source">The sender address or sanitised file source.</param>
/// <param name="TotalEvents">All lines in the file's group.</param>
/// <param name="UnmatchedEvents">Lines no pattern matched.</param>
/// <param name="UnparsedEvents">Lines a pattern matched but could not parse.</param>
/// <param name="LocalOnlyEvents">Local events, not uploaded.</param>
/// <param name="OutboundEvents">Outbound events, not uploaded unless outbound upload is on.</param>
/// <param name="IgnoredEvents">Lines a pattern recognised and ignores.</param>
/// <param name="DeviceId">The firewall's serial or host name, unhashed. Set only for a device-level group.</param>
/// <param name="DeviceIdSource">Where the identity came from: DeviceField or SyslogHeader.</param>
/// <param name="DeviceName">The firewall's human-readable name when the logs give one. It can equal <c>DeviceId</c> when the only identifier is a name.</param>
/// <param name="ReplacesDeviceId">The previous device ID at this source, when its only firewall was renamed.</param>
/// <param name="InboundEvents">Events classified inbound, including reply packets.</param>
/// <param name="ReplyPacketEvents">Inbound events detected as replies, not uploaded.</param>
/// <param name="Product">The firewall product most matched lines in the file belong to, when one product clearly dominates.</param>
public sealed record EventsMetaData(
    string IngestionMethod,
    string Source,
    int TotalEvents,
    int UnmatchedEvents,
    int UnparsedEvents,
    int LocalOnlyEvents,
    int OutboundEvents = 0,
    int IgnoredEvents = 0,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? DeviceId = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? DeviceIdSource = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? DeviceName = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? ReplacesDeviceId = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] int InboundEvents = 0,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] int ReplyPacketEvents = 0,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Product = null);
