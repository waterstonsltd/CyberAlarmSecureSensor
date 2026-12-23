using System.Text.Json.Serialization;

namespace CyberAlarm.SyslogRelay.Common.Status.Models;

public sealed class Pattern
{
    public string Name { get; init; } = string.Empty;

    // The firewall product this pattern belongs to, shared by every pattern for that product. Null for
    // patterns that are not tied to one product. Omitted when null so older payloads are unchanged.
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Product { get; init; }

    public int Priority { get; init; }

    public string ParserClass { get; init; } = string.Empty;

    public object? ParserConfig { get; init; }

    public List<PatternRule> Rules { get; init; } = [];

    public string[] IgnoreIfContaining { get; init; } = [];
}
