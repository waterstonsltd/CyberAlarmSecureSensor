using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Text.RegularExpressions;

namespace CyberAlarm.SyslogRelay.Domain.DeviceIdentification;

/// <summary>
/// Reads the host field of a syslog header: RFC 5424 (<c>&lt;pri&gt;1 timestamp host app ...</c>, <c>-</c> means none) or
/// RFC 3164 (<c>&lt;pri&gt;Mmm dd hh:mm:ss host ...</c>, also with an ISO 8601 timestamp). An optional octet count may
/// come first. A token that is really a program tag (<c>kernel:</c>, <c>filterlog[123]:</c>) is not a host.
/// </summary>
internal static partial class SyslogHeader
{
    private const int MaxHostLength = 255;

    private static readonly HashSet<string> GenericHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "localhost", "emerg", "alert", "crit", "err", "error", "warn", "warning", "notice", "info", "debug", "smoothwall",
    };

    public static bool TryGetHost(string? line, [NotNullWhen(true)] out string? host)
    {
        host = null;
        if (string.IsNullOrEmpty(line))
        {
            return false;
        }

        var match = HeaderRegex().Match(line);
        if (!match.Success)
        {
            return false;
        }

        var value = match.Groups["host"].Value;
        return TryNormaliseHost(value, out host);
    }

    /// <summary>
    /// Checks a host token the way every header host is checked (not <c>-</c>, no trailing colon or program tag, host-name
    /// characters, at most 255 characters) and lower-cases it, so <c>FW01</c> and <c>fw01</c> are one firewall.
    /// </summary>
    public static bool TryNormaliseHost(string value, [NotNullWhen(true)] out string? host)
    {
        host = null;
        if (value == "-" || value.EndsWith(':') || value.Contains('[', StringComparison.Ordinal) || !IsHostName(value))
        {
            return false;
        }

        host = value.ToLowerInvariant();
        return true;
    }

    /// <summary>
    /// Gets a value indicating whether a host says nothing about which firewall sent the line: an address (the sender
    /// address already covers it), <c>localhost</c>, a syslog severity word (Untangle writes its log level where the host
    /// belongs) or a product's default host name that every appliance shares.
    /// </summary>
    public static bool IsGeneric(string host) =>
        IPAddress.TryParse(host, out _) || GenericHosts.Contains(host);

    // Letters, digits, dots, hyphens and underscores, at most 255 characters, or an IP address. Rejects key=value pairs, CSV fields and CEF headers.
    private static bool IsHostName(string value) =>
        value.Length <= MaxHostLength && (IPAddress.TryParse(value, out _) || value.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_'));

    [GeneratedRegex(
        @"^(?:\d+\s+)?(?:<\d{1,3}>)?(?:1\s+\S+\s+|(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+)(?<host>\S+)\s",
        RegexOptions.CultureInvariant,
        matchTimeoutMilliseconds: 1000)]
    private static partial Regex HeaderRegex();
}
