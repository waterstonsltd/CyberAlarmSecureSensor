using System.Text.RegularExpressions;
using CyberAlarm.SyslogRelay.Common.Models;
using CyberAlarm.SyslogRelay.Common.Models.ParserConfiguration;
using CyberAlarm.SyslogRelay.Domain.Parsing.Errors;
using FluentResults;

namespace CyberAlarm.SyslogRelay.Domain.Parsing.WatchGuard;

// Parses RFC3164 syslog messages forwarded directly from WatchGuard Firebox devices.
// Handles multiple message formats:
//   - Standard (3000-0148): <action> <srcIface> <dstIface> <pktLen> <proto> <ttl> <tos> <srcIp> <dstIp> <srcPort> <dstPort> ...
//   - Short (3000-0151): <action> <srcIface> <dstIface> <proto> <srcIp> <dstIp> <srcPort> <dstPort> ...
//   - With fqdn prefix: fqdn_dst_match="x" <action> ...
//   - ICMP: <action> <srcIface> <dstIface> icmp <srcIp> <dstIp> <icmpType> ...
//   - Multi-word interface names: <action> <word> <word> ... <proto> <srcIp> <dstIp> ...
internal sealed partial class WatchGuardFireboxParser : WatchGuardParserBase
{
    private const string RegexPattern =
        @"(?<action>Allow|Deny)\s+" +
        @"(?:\S+\s+)*?" +
        @"(?:\d+\s+)?" +
        @"(?<protocol>tcp|udp|icmp)\s+" +
        @"(?:\d+\s+\d+\s+)?" +
        @"(?<srcIp>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s+" +
        @"(?<dstIp>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})" +
        @"(?:\s+(?<srcPort>\d+)\s+(?<dstPort>\d+))?";

    protected override Result<ParseResult> ParseLog(string log, WatchGuardParserConfig config)
    {
        var match = FireboxMessageRegex().Match(log);
        if (!match.Success)
        {
            return new FormatError();
        }

        var action = ToAction(match.From("action"), config);
        var protocol = match.From("protocol").ToProtocol();
        var sourceIp = match.From("srcIp");
        var destinationIp = match.From("dstIp");

        // Only extract ports for TCP/UDP protocols
        int? sourcePort = null;
        int? destinationPort = null;
        if (protocol is EventProtocol.Tcp or EventProtocol.Udp)
        {
            sourcePort = match.NumberFrom("srcPort");
            destinationPort = match.NumberFrom("dstPort");
        }

        TimeSpan? duration = default;
        long? bytes = default;

        var keyValues = ParseKeyValuesFromRegex(log);
        if (keyValues != null)
        {
            duration = keyValues.ExtractDuration(config.DurationKeys, config.DurationIsSeconds);
            bytes = keyValues.ExtractBytes([], config.SentBytesKeys, config.ReceivedBytesKeys);
        }

        return new ParseResult(
            sourceIp,
            destinationIp,
            sourcePort,
            destinationPort,
            protocol,
            action,
            duration,
            bytes)
        {
            IsConnectionStart = ConnectionStart(log, protocol),
        };
    }

    protected override DeviceIdentity? ParseDevice(string log)
    {
        // Firebox headers carry the device name, then its serial, then "(timestamp)".
        var match = FireboxDeviceRegex().Match(log);
        return match.Success
            ? new(match.From("serial"), DeviceIdSource.DeviceField, match.From("name"))
            : null;
    }

    // Packet lines (3000-0148, 3000-0149) carry the TCP flags after "offset N"; 3000-0151 logs a whole session.
    private static bool? ConnectionStart(string log, EventProtocol protocol)
    {
        if (log.Contains("msg_id=\"3000-0151\"", StringComparison.Ordinal))
        {
            return true;
        }

        if (protocol != EventProtocol.Tcp)
        {
            return null;
        }

        var flags = TcpFlagsRegex().Match(log);
        return flags.Success ? ConfiguredFields.ToConnectionStart(flags.From("flags")) : null;
    }

    [GeneratedRegex(@"\boffset\s+\d+\s+(?<flags>[A-Z]+)(?=\s)", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 1000)]
    private static partial Regex TcpFlagsRegex();

    [GeneratedRegex(RegexPattern, RegexOptions.IgnoreCase, matchTimeoutMilliseconds: 1000)]
    private static partial Regex FireboxMessageRegex();

    [GeneratedRegex(
        @"^(?:<\d{1,3}>)?[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+(?<name>\S+)\s+(?<serial>[A-Z0-9]{8,})\s+\(\d{4}-",
        RegexOptions.CultureInvariant,
        matchTimeoutMilliseconds: 1000)]
    private static partial Regex FireboxDeviceRegex();
}
