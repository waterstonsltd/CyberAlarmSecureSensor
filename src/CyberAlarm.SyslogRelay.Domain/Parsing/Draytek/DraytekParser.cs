using System.Text.RegularExpressions;
using CyberAlarm.SyslogRelay.Common.Models;
using CyberAlarm.SyslogRelay.Domain.Parsing.Errors;
using FluentResults;

namespace CyberAlarm.SyslogRelay.Domain.Parsing.Draytek;

// Parses Draytek router/firewall filter log messages of the form:
//   ...[FILTER][Pass][LAN/RT/VPN->WAN, ...][@S:R=rule, srcIP:srcPort->dstIP:dstPort][TCP][...]
//   ...[FILTER][Pass][WAN->LAN/RT/VPN, ...][@S:R=rule, srcIP->dstIP][ICMP][...]
//   ...[FILTER][Pass][WAN->LAN/RT/VPN, ...][@S:R=rule, srcIP->dstIP][PR 47][...]
//
// Action values: Pass → Allow, Block → Deny, Drop → Drop.
// ICMP and other non-TCP/UDP protocols omit ports — src_port and dst_port groups are optional.
// Draytek uses [PR N] notation for protocols not named explicitly, where N is the IANA protocol number.
//
// The syslog header holds the router name, then an optional MAC (12 hex digits): NAME is the router name and is the device
// ID and name; the MAC is not on every line, so it is not used.
internal sealed partial class DraytekParser : IParser, IDeviceAwareParser
{
    private const int MaxNameLength = 255;

    public bool UseSyslogHostAsDevice => false;

    public Result Initialise(object? config) => Result.Ok();

    public Result<ParseResult> Parse(string log) => Parse(log, out _);

    public DeviceIdentity? FindDevice(string log) => string.IsNullOrEmpty(log) ? null : ReadDevice(log);

    public Result<ParseResult> Parse(string log, out DeviceIdentity? device)
    {
        ArgumentException.ThrowIfNullOrEmpty(log);
        device = ReadDevice(log);

        var match = LogPattern().Match(log);
        if (!match.Success)
        {
            return new FormatError();
        }

        var sourceIp = match.From("src_ip");
        var destinationIp = match.From("dst_ip");
        var sourcePort = match.NumberFrom("src_port");
        var destinationPort = match.NumberFrom("dst_port");
        var protocol = ResolveProtocol(match.From("proto"), match.From("proto_num"));
        var action = ResolveAction(match.From("action"));

        var result = new ParseResult(sourceIp, destinationIp, sourcePort, destinationPort, protocol, action);
        var flags = match.From("flags");
        return flags.Length == 0 ? result : result with { IsConnectionStart = ConfiguredFields.ToConnectionStart(flags) };
    }

    // The router name set on the device is the header host, ended by a colon (a name that is not plain host-name
    // characters, which SyslogHeader would also reject, is not read). Many firmware versions then add the
    // MAC address, but not every line carries one, so the name is the identity.
    private static DeviceIdentity? ReadDevice(string log)
    {
        var match = HeaderPattern().Match(log);
        var name = match.Success ? match.Groups["name"].Value : null;
        return name is { Length: > 0 and <= MaxNameLength }
            ? new(name, DeviceIdSource.DeviceField, name)
            : null;
    }

    private static EventAction ResolveAction(string action) =>
        action switch
        {
            "Pass" => EventAction.Allow,
            "Block" => EventAction.Deny,
            "Drop" => EventAction.Drop,
            _ => EventAction.Unknown,
        };

    private static EventProtocol ResolveProtocol(string proto, string protoNum)
    {
        if (!string.IsNullOrEmpty(protoNum) && int.TryParse(protoNum, out var number))
        {
            var byNumber = (EventProtocol)number;
            return Enum.IsDefined(byNumber) ? byNumber : EventProtocol.Unknown;
        }

        return proto.ToProtocol();
    }

    // The syslog header before the log text: [length ]<PRI>Mmm dd hh:mm:ss NAME: [MAC:]
    [GeneratedRegex(
        @"^(?:\d+\s+)?(?:<\d{1,3}>)?[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+(?<name>[A-Za-z0-9._-]+):(?=\s|\[|$)",
        RegexOptions.CultureInvariant,
        matchTimeoutMilliseconds: 1000)]
    private static partial Regex HeaderPattern();

    // Matches the Draytek FILTER log structure.
    // Group layout:
    //   action     — Pass | Block | Drop
    //   src_ip     — source IP address
    //   src_port   — source port (absent for ICMP / non-TCP/UDP)
    //   dst_ip     — destination IP address
    //   dst_port   — destination port (absent for ICMP / non-TCP/UDP)
    //   proto      — named protocol: TCP | UDP | ICMP etc.
    //   proto_num  — numeric protocol from [PR N] notation (IANA number)
    //   flags      — TCP flags from "Flag=" in the next bracket (absent when the line has none)
    [GeneratedRegex(
        @"\[FILTER\]\[(?<action>\w+)\]\[[^\]]+\]\[@S:R=[^,]+,\s+(?<src_ip>[\d.]+)(?::(?<src_port>\d+))?->(?<dst_ip>[\d.]+)(?::(?<dst_port>\d+))?\]\[(?:(?<proto>\w+)|PR (?<proto_num>\d+))\](?:\[[^\]]*?\bFlag=(?<flags>[A-Z]+))?",
        RegexOptions.None,
        matchTimeoutMilliseconds: 1000)]
    private static partial Regex LogPattern();
}
