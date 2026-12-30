using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using CyberAlarm.SyslogRelay.Common.Models;
using CyberAlarm.SyslogRelay.Common.Models.ParserConfiguration;

namespace CyberAlarm.SyslogRelay.Domain.Parsing;

/// <summary>
/// Applies the optional direction and device keys of a <see cref="ParserConfig"/> (<c>directionRules</c>,
/// <c>deviceIdKeys</c>, <c>connectionStartKeys</c>, <c>sessionLogging</c>, <c>translatedSourceIpKeys</c>) to a parsed line.
/// Used by the generic parsers; vendor parsers set these fields in code.
/// </summary>
internal static class ConfiguredFields
{
    private static readonly SearchValues<char> FlagLetters = SearchValues.Create("SAFRPU");

    public static bool IsConfigured(ParserConfig config) =>
        config.DirectionRules.Length > 0 ||
        config.DeviceIdKeys.Length > 0 ||
        config.ConnectionStartKeys.Length > 0 ||
        config.TranslatedSourceIpKeys.Length > 0 ||
        config.SessionLogging;

    /// <summary>Gets every field key the configured fields read, so parsers that filter keys keep them.</summary>
    public static IEnumerable<string> Keys(ParserConfig config) =>
        config.DirectionRules.Select(r => r.Key).OfType<string>()
            .Concat(config.DeviceIdKeys)
            .Concat(config.ConnectionStartKeys)
            .Concat(config.TranslatedSourceIpKeys);

    public static string? FindInvalidRule(ParserConfig config) =>
        config.DirectionRules.Select((rule, index) => (rule, index)).Where(r => r.rule is null || !r.rule.IsValid())
            .Select(r => $"directionRules[{r.index}] must have either 'key' with 'values', or 'contains', and a direction.")
            .FirstOrDefault();

    public static DeviceIdentity? FindDevice<TFields>(ParserConfig config, TFields fields)
        where TFields : struct, IFieldSource =>
        Device(config.DeviceIdKeys, fields);

    public static ParseResult Apply<TFields>(ParseResult result, ParserConfig config, string log, TFields fields, out DeviceIdentity? device)
        where TFields : struct, IFieldSource
    {
        device = null;
        if (!IsConfigured(config))
        {
            return result;
        }

        var direction = StatedDirection(config.DirectionRules, log, fields);
        device = Device(config.DeviceIdKeys, fields);

        var fallbackStart = config.SessionLogging ? true : result.IsConnectionStart;

        return result with
        {
            Direction = direction ?? result.Direction,
            DirectionSource = direction is null ? result.DirectionSource : DirectionSource.Stated,
            IsConnectionStart = TryGetFirst(config.ConnectionStartKeys, fields, out var flags)
                ? ToConnectionStart(flags)
                : fallbackStart,
            TranslatedSourceIp = TryGetFirst(config.TranslatedSourceIpKeys, fields, out var translated) ? translated : result.TranslatedSourceIp,
        };
    }

    /// <summary>
    /// Reads TCP flags, written as words (<c>SYN,ACK</c>) or as letters (<c>S</c>, <c>SA</c>, <c>PA</c>): SYN without ACK
    /// starts a connection; any other recognised flags mean a later packet; anything else is not known.
    /// </summary>
    internal static bool? ToConnectionStart(string flags)
    {
        bool syn = false, ack = false, other = false;
        foreach (var range in flags.AsSpan().SplitAny(" ,;|/+_-"))
        {
            var token = flags.AsSpan(range).Trim();
            ApplyFlagToken(token, ref syn, ref ack, ref other);
        }

        if (syn && !ack)
        {
            return true;
        }

        return syn || ack || other ? false : null;
    }

    private static void ApplyFlagToken(ReadOnlySpan<char> token, ref bool syn, ref bool ack, ref bool other)
    {
        if (token.Equals("SYN", StringComparison.OrdinalIgnoreCase))
        {
            syn = true;
        }
        else if (token.Equals("ACK", StringComparison.OrdinalIgnoreCase))
        {
            ack = true;
        }
        else if (token.Equals("FIN", StringComparison.OrdinalIgnoreCase) ||
                 token.Equals("RST", StringComparison.OrdinalIgnoreCase) ||
                 token.Equals("PSH", StringComparison.OrdinalIgnoreCase) ||
                 token.Equals("URG", StringComparison.OrdinalIgnoreCase))
        {
            other = true;
        }
        else if (!token.IsEmpty && token.IndexOfAnyExcept(FlagLetters) < 0)
        {
            foreach (var letter in token)
            {
                switch (letter)
                {
                    case 'S':
                        syn = true;
                        break;
                    case 'A':
                        ack = true;
                        break;
                    default:
                        other = true;
                        break;
                }
            }
        }
    }

    private static EventDirection? StatedDirection<TFields>(DirectionRule[] rules, string log, TFields fields)
        where TFields : struct, IFieldSource
    {
        foreach (var rule in rules)
        {
            if (string.IsNullOrEmpty(rule.Key))
            {
                foreach (var marker in rule.Contains)
                {
                    if (log.Contains(marker, StringComparison.Ordinal))
                    {
                        return rule.Direction;
                    }
                }
            }
            else if (fields.TryGetValue(rule.Key, out var value) && rule.Values.Contains(value, StringComparer.OrdinalIgnoreCase))
            {
                return rule.Direction;
            }
        }

        return null;
    }

    /// <summary>
    /// The first key present gives the device ID; a later key with a different value gives its name. A value that is a
    /// distinguished name (<c>CN=name,O=...</c>) counts as its common name, and as nothing when it has none.
    /// </summary>
    private static DeviceIdentity? Device<TFields>(string[] keys, TFields fields)
        where TFields : struct, IFieldSource
    {
        string? deviceId = null;
        foreach (var key in keys)
        {
            if (!fields.TryGetValue(key, out var value))
            {
                continue;
            }

            if (DistinguishedName.IsDistinguishedName(value))
            {
                value = DistinguishedName.GetCommonName(value);
                if (value is null)
                {
                    continue;
                }
            }

            if (deviceId is null)
            {
                deviceId = value;
            }
            else if (!value.Equals(deviceId, StringComparison.OrdinalIgnoreCase))
            {
                return new(deviceId, DeviceIdSource.DeviceField, value);
            }
        }

        return deviceId is null ? null : new(deviceId, DeviceIdSource.DeviceField);
    }

    private static bool TryGetFirst<TFields>(string[] keys, TFields fields, [NotNullWhen(true)] out string? value)
        where TFields : struct, IFieldSource
    {
        foreach (var key in keys)
        {
            if (fields.TryGetValue(key, out value))
            {
                return true;
            }
        }

        value = null;
        return false;
    }
}
