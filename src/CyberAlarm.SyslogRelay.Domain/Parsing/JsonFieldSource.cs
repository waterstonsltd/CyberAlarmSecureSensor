using System.Diagnostics.CodeAnalysis;
using System.Text.Json;

namespace CyberAlarm.SyslogRelay.Domain.Parsing;

internal readonly struct JsonFieldSource(JsonElement root) : IFieldSource
{
    public bool TryGetValue(string key, [NotNullWhen(true)] out string? value)
    {
        value = null;
        if (root.TryGetProperty(key, out var element))
        {
            value = element.ValueKind switch
            {
                JsonValueKind.String => element.GetString(),
                JsonValueKind.Number or JsonValueKind.True or JsonValueKind.False => element.GetRawText(),
                _ => null,
            };
        }

        return !string.IsNullOrEmpty(value);
    }
}
