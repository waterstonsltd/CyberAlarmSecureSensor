using System.Diagnostics.CodeAnalysis;

namespace CyberAlarm.SyslogRelay.Domain.Parsing;

internal readonly struct DictionaryFieldSource(Dictionary<string, string> keyValues) : IFieldSource
{
    public bool TryGetValue(string key, [NotNullWhen(true)] out string? value) =>
        keyValues.TryGetValue(key, out value) && !string.IsNullOrEmpty(value);
}
