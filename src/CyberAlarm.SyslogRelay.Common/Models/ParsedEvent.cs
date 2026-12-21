using System.Text.Json.Serialization;

namespace CyberAlarm.SyslogRelay.Common.Models;

public sealed record ParsedEvent(
    DateTime Timestamp,
    EventSource EventSource,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? RawData,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? PatternName,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] ParseResult? ParseResult,
    ValidationStatus ValidationStatus,

    // Relay-only: the firewall that logged the event. Kept between stages so uploads can be grouped by firewall,
    // and never uploaded per event because the upload record does not carry them.
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? DeviceId = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] DeviceIdSource? DeviceIdSource = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? DeviceName = null);
