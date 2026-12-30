namespace CyberAlarm.SyslogRelay.Common.Models.ParserConfiguration;

public class ParserConfig
{
    public required string[] SourceIpKeys { get; init; }

    public required string[] DestinationIpKeys { get; init; }

    public bool IsDestinationIpOptional { get; init; }

    public required string[] SourcePortKeys { get; init; }

    public bool IsSourcePortOptional { get; init; }

    public required string[] DestinationPortKeys { get; init; }

    public bool IsDestinationPortOptional { get; init; }

    public required string[] ProtocolKeys { get; init; }

    public bool IsProtocolOptional { get; init; }

    public required string[] ActionKeys { get; init; }

    public bool IsActionOptional { get; init; }

    public string[] AllowActionValues { get; init; } = [];

    public string[] DenyActionValues { get; init; } = [];

    public string[] DropActionValues { get; init; } = [];

    public string[] CloseActionValues { get; init; } = [];

    public string[] ResetActionValues { get; init; } = [];

    public string[] TimeoutActionValues { get; init; } = [];

    public string[] DurationKeys { get; init; } = [];

    /// <summary>
    /// Gets a value indicating whether <see langword="true"/>, values matched by <see cref="DurationKeys"/> are treated as
    /// integer seconds rather than a <see cref="TimeSpan"/>-parseable string.
    /// </summary>
    public bool DurationIsSeconds { get; init; }

    public string[] TotalBytesKeys { get; init; } = [];

    public string[] SentBytesKeys { get; init; } = [];

    public string[] ReceivedBytesKeys { get; init; } = [];

    /// <summary>
    /// Gets the directions the firewall states. The first matching rule sets <see cref="ParseResult.Direction"/>, with
    /// <see cref="DirectionSource.Stated"/>; no match leaves the direction unknown.
    /// </summary>
    public DirectionRule[] DirectionRules { get; init; } = [];

    /// <summary>
    /// Gets the keys of product-defined device fields, serial first. The first key present gives
    /// <see cref="ParseResult.DeviceId"/>; a later key present gives <see cref="ParseResult.DeviceName"/>.
    /// </summary>
    public string[] DeviceIdKeys { get; init; } = [];

    /// <summary>
    /// Gets the keys holding TCP flags. A value with SYN and no ACK sets <see cref="ParseResult.IsConnectionStart"/> to
    /// <see langword="true"/>; any other TCP flags set it to <see langword="false"/>.
    /// </summary>
    public string[] ConnectionStartKeys { get; init; } = [];

    public string[] TranslatedSourceIpKeys { get; init; } = [];

    /// <summary>
    /// Gets a value indicating whether each line of this pattern logs a whole session rather than a packet. A logged
    /// session is a connection start, so a line with no TCP flags is never guessed to be a reply from its ports. Set for
    /// firewalls that log sessions without stating their direction.
    /// </summary>
    public bool SessionLogging { get; init; }

    /// <summary>
    /// Gets a value indicating whether the syslog header host is a reliable device identity for this pattern, even when no
    /// <see cref="DeviceIdKeys"/> match. Opt-in, because the header is sometimes a collector's name.
    /// </summary>
    public bool UseSyslogHostAsDevice { get; init; }

    /// <summary>
    /// Gets markers that, on a line the relay does not parse (ignored or unparsable), stop the device fields being read.
    /// For lines another product logs through the firewall, such as endpoint agents, whose device ID is not the firewall's.
    /// </summary>
    public string[] NoDeviceIfContaining { get; init; } = [];
}
