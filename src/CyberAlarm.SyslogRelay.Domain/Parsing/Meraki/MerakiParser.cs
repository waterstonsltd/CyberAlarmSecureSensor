using System.Text.RegularExpressions;
using CyberAlarm.SyslogRelay.Common.Models;
using CyberAlarm.SyslogRelay.Domain.Parsing.Errors;
using FluentResults;

namespace CyberAlarm.SyslogRelay.Domain.Parsing.Meraki;

internal sealed partial class MerakiParser : IParser, IDeviceAwareParser
{
    private static readonly HashSet<string> SupportedEventTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        "ip_flow_start",
        "ip_flow_end",
        "flows",
        "firewall",
        "gp_firewall",
        "vpn_firewall",
        "cellular_firewall",
        "bridge_anyconnect_client_vpn_firewall",
    };

    public bool UseSyslogHostAsDevice => false;

    public Result Initialise(object? config) => Result.Ok();

    public Result<ParseResult> Parse(string log) => Parse(log, out _);

    public Result<ParseResult> Parse(string log, out DeviceIdentity? device)
    {
        ArgumentException.ThrowIfNullOrEmpty(log);
        device = null;

        var match = LogPattern().Match(log);
        if (!match.Success)
        {
            return new FormatError();
        }

        // The token after the epoch timestamp is the device name set in the Meraki dashboard. Meraki logs no serial, so
        // the name is both the identifier and the name members see.
        device = ReadDevice(match);

        var eventType = match.Groups["event_type"].Value;
        if (!SupportedEventTypes.Contains(eventType))
        {
            return new UnparsableEventError([
                new(nameof(eventType), eventType),
            ]);
        }

        var content = match.Groups["content"].Value;
        var (keyValues, patternValue) = ParseContent(content);
        if (keyValues.Count == 0)
        {
            return new FormatError();
        }

        if (!keyValues.TryGetValue("src", out var sourceIp)
            || !keyValues.TryGetValue("dst", out var destinationIp)
            || !keyValues.TryGetValue("protocol", out var protocolValue))
        {
            return new UnparsableEventError([
                new(nameof(eventType), eventType),
                new(nameof(content), content),
            ]);
        }

        keyValues.TryGetValue("sport", out var sourcePortValue);
        keyValues.TryGetValue("dport", out var destinationPortValue);

        // Meraki logs each flow once, not each packet, so a line is never a reply to an earlier connection.
        return new ParseResult(
            sourceIp,
            destinationIp,
            sourcePortValue.ToPort(),
            destinationPortValue.ToPort(),
            protocolValue.ToProtocol(),
            ResolveAction(eventType, patternValue, keyValues.GetValueOrDefault("decision")))
        {
            IsConnectionStart = true,
            TranslatedSourceIp = keyValues.GetValueOrDefault("translated_src_ip"),
        };
    }

    // Reads the device on any matching line, even one Parse rejects for its event type or content.
    public DeviceIdentity? FindDevice(string log)
    {
        if (string.IsNullOrEmpty(log))
        {
            return null;
        }

        var match = LogPattern().Match(log);
        return match.Success ? ReadDevice(match) : null;
    }

    private static DeviceIdentity ReadDevice(Match match)
    {
        var deviceName = match.Groups["device"].Value;
        return new(deviceName, DeviceIdSource.DeviceField, deviceName);
    }

    private static (Dictionary<string, string> KeyValues, string? PatternValue) ParseContent(string content)
    {
        var patternIndex = content.IndexOf(" pattern:", StringComparison.OrdinalIgnoreCase);
        var keyValueSection = patternIndex >= 0 ? content[..patternIndex] : content;
        var patternValue = patternIndex >= 0
            ? content[(patternIndex + " pattern:".Length)..].Trim()
            : null;

        var keyValues = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        keyValueSection.ParseKeyValues(keyValues);

        return (keyValues, patternValue ?? keyValues.GetValueOrDefault("pattern"));
    }

    private static EventAction ResolveAction(string eventType, string? patternValue, string? decision)
    {
        if (eventType.Equals("gp_firewall", StringComparison.OrdinalIgnoreCase))
        {
            return decision?.ToLowerInvariant() switch
            {
                "allowed" => EventAction.Allow,
                "blocked" => EventAction.Deny,
                _ => EventAction.Unknown,
            };
        }

        var actionToken = GetActionToken(patternValue);
        if (actionToken is not null)
        {
            return actionToken.ToLowerInvariant() switch
            {
                "0" or "allow" => EventAction.Allow,
                "1" or "deny" => EventAction.Deny,
                _ => EventAction.Unknown,
            };
        }

        return eventType.Equals("ip_flow_start", StringComparison.OrdinalIgnoreCase)
            || eventType.Equals("ip_flow_end", StringComparison.OrdinalIgnoreCase)
            ? EventAction.Allow
            : EventAction.Unknown;
    }

    private static string? GetActionToken(string? patternValue)
    {
        if (string.IsNullOrWhiteSpace(patternValue))
        {
            return null;
        }

        var separatorIndex = patternValue.IndexOf(' ');
        return separatorIndex >= 0 ? patternValue[..separatorIndex] : patternValue;
    }

    [GeneratedRegex(
        @"^(?:(?:\d+\s+)?<\d+>(?:1\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+-\s+|(?:\w{3}\s+\d+\s+\d+:\d+:\d+\s+\S+\s+)?1\s+))?"
        + @"\d+\.\d+\s+(?<device>\S+)\s+(?<event_type>\S+)\s+(?<content>.+)$",
        RegexOptions.None,
        matchTimeoutMilliseconds: 1000)]
    private static partial Regex LogPattern();
}
