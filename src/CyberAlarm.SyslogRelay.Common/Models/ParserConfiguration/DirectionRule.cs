namespace CyberAlarm.SyslogRelay.Common.Models.ParserConfiguration;

/// <summary>
/// A direction the firewall states on the line. Either <see cref="Key"/> with <see cref="Values"/> (the parsed field equals
/// one of the values, ignoring case) or <see cref="Contains"/> (the raw line contains one of the values). Use only fields
/// and markers the product defines, never admin-named zones or interfaces.
/// </summary>
public sealed class DirectionRule
{
    public string? Key { get; init; }

    public string[] Values { get; init; } = [];

    public string[] Contains { get; init; } = [];

    public required EventDirection Direction { get; init; }

    public bool IsValid() =>
        Enum.IsDefined(Direction) &&
        (string.IsNullOrEmpty(Key)
            ? Values.Length == 0 && Contains.Length > 0 && Contains.All(v => !string.IsNullOrEmpty(v))
            : Contains.Length == 0 && Values.Length > 0);
}
