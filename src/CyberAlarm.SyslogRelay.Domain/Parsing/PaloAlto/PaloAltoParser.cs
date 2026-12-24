using System.Globalization;
using System.Text.RegularExpressions;
using CyberAlarm.SyslogRelay.Common.Models;
using CyberAlarm.SyslogRelay.Domain.Parsing.Errors;
using FluentResults;

namespace CyberAlarm.SyslogRelay.Domain.Parsing.PaloAlto;

// Parses Palo Alto PAN-OS TRAFFIC and THREAT log messages forwarded via syslog.
// The syslog message payload is a comma-separated CSV string with positional fields.
//
// Syslog format (RFC 5424 with optional octet-count prefix):
//   [octet_count ]<PRI>1 TIMESTAMP HOSTNAME - - - - CSV
//
// CSV field layout (0-indexed) — shared across TRAFFIC and THREAT:
//   [3]=type  [4]=subtype  [7]=src_ip  [8]=dst_ip
//   [24]=src_port  [25]=dst_port  [29]=protocol  [30]=action
//   [2]=serial number (device ID)
//
// TRAFFIC-only additional fields:
//   [31]=bytes_total  [36]=elapsed_secs  [52]=device name
//
// THREAT field [31] is "Misc" (threat name) — not bytes. THREAT [59]=device name.
//
// Action semantics:
//   allow          → Allow
//   deny           → Deny (sends TCP RST / ICMP unreachable to sender)
//   drop           → Drop (silent discard, no response sent)
//   reset-client   → Deny (TCP RST sent to client only)
//   reset-server   → Deny (TCP RST sent to server only)
//   reset-both     → Deny (TCP RST sent to both endpoints)
internal sealed partial class PaloAltoParser : IParser, IDeviceAwareParser
{
    private const int MinFields = 31;
    private const int MinFieldsForBytesAndDuration = 37;
    private const int SerialNumberField = 2;
    private const int LogTypeField = 3;

    // Device Name, from the published PAN-OS log formats. Confirmed against TRAFFIC samples; THREAT is from the
    // published format only (no THREAT samples).
    private const int TrafficDeviceNameField = 52;
    private const int ThreatDeviceNameField = 59;

    public bool UseSyslogHostAsDevice => false;

    public Result Initialise(object? config) => Result.Ok();

    public Result<ParseResult> Parse(string log) => Parse(log, out _);

    public Result<ParseResult> Parse(string log, out DeviceIdentity? device)
    {
        ArgumentException.ThrowIfNullOrEmpty(log);
        device = null;

        var fields = SplitCsv(log);
        if (fields is null || fields.Length < MinFields)
        {
            return new FormatError();
        }

        var logType = fields[3];
        if (logType != "TRAFFIC" && logType != "THREAT")
        {
            return new FormatError();
        }

        var action = ResolveAction(fields[30]);
        var protocol = fields[29].ToProtocol();
        var srcIp = fields[7];
        var dstIp = fields[8];
        int? srcPort = null;
        int? dstPort = null;

        if (HasPorts(protocol))
        {
            srcPort = fields[24].ToPort();
            dstPort = fields[25].ToPort();
        }

        long? bytes = null;
        TimeSpan? duration = null;

        if (logType == "TRAFFIC" && fields.Length >= MinFieldsForBytesAndDuration)
        {
            bytes = fields[31].ToLong();

            if (long.TryParse(fields[36], NumberStyles.Integer, CultureInfo.InvariantCulture, out var elapsed))
            {
                duration = TimeSpan.FromSeconds(elapsed);
            }
        }

        device = ReadDevice(fields);

        // PAN-OS logs sessions, not packets, so a line is never a reply to an earlier connection.
        return new ParseResult(srcIp, dstIp, srcPort, dstPort, protocol, action, duration, bytes) { IsConnectionStart = true };
    }

    // The serial is at the same index in every PAN-OS log type, so any type identifies its device. The name index is
    // known only for TRAFFIC and THREAT; for other types the layout is unknown, so the name is null.
    public DeviceIdentity? FindDevice(string log)
    {
        if (string.IsNullOrEmpty(log))
        {
            return null;
        }

        var fields = SplitCsv(log);
        return fields is null ? null : ReadDevice(fields);
    }

    private static bool HasPorts(EventProtocol protocol) =>
        protocol is EventProtocol.Tcp or EventProtocol.Udp;

    private static string[]? SplitCsv(string log)
    {
        var match = LogPattern().Match(log);
        return match.Success ? match.Groups["csv"].Value.Split(',') : null;
    }

    private static DeviceIdentity? ReadDevice(string[] fields)
    {
        if (fields.Length <= SerialNumberField || string.IsNullOrWhiteSpace(fields[SerialNumberField]))
        {
            return null;
        }

        return new(fields[SerialNumberField], DeviceIdSource.DeviceField, GetDeviceName(fields));
    }

    private static string? GetDeviceName(string[] fields)
    {
        if (fields.Length <= LogTypeField)
        {
            return null;
        }

        var index = fields[LogTypeField] switch
        {
            "TRAFFIC" => TrafficDeviceNameField,
            "THREAT" => ThreatDeviceNameField,
            _ => -1,
        };

        return index >= 0 && index < fields.Length && !string.IsNullOrWhiteSpace(fields[index]) ? fields[index].Trim() : null;
    }

    private static EventAction ResolveAction(string action) =>
        action switch
        {
            "allow" => EventAction.Allow,
            "deny" => EventAction.Deny,         // active rejection — RST / ICMP unreachable sent to sender
            "drop" => EventAction.Drop,         // silent discard — no response sent
            "reset-client" => EventAction.Deny, // TCP RST sent to client only
            "reset-server" => EventAction.Deny, // TCP RST sent to server only
            "reset-both" => EventAction.Deny,   // TCP RST sent to both endpoints
            _ => EventAction.Unknown,
        };

    // Matches PAN-OS syslog with optional octet-count prefix.
    // Supports both RFC 5424 and RFC 3164 (BSD-style) formats:
    //   RFC 5424: <PRI>1 TIMESTAMP HOSTNAME - - - - CSV
    //   RFC 3164: <PRI>Mon DD HH:MM:SS HOSTNAME CSV
    // The CSV payload always begins with "1," (future-use field).
    [GeneratedRegex(
        @"(?:\d+\s+)?<\d+>(?:1\s+\S+\s+\S+\s+-\s+-\s+-\s+-\s+|\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+\s+)(?<csv>1,.+)$",
        RegexOptions.None,
        matchTimeoutMilliseconds: 1000)]
    private static partial Regex LogPattern();
}
