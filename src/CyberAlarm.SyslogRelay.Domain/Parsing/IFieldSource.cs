using System.Diagnostics.CodeAnalysis;

namespace CyberAlarm.SyslogRelay.Domain.Parsing;

/// <summary>
/// Reads a named field from a parsed line, whatever shape the parser holds it in.
/// </summary>
internal interface IFieldSource
{
    bool TryGetValue(string key, [NotNullWhen(true)] out string? value);
}
