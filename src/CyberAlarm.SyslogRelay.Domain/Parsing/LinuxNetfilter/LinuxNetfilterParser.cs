using System.Text.RegularExpressions;
using CyberAlarm.SyslogRelay.Common.Models;
using CyberAlarm.SyslogRelay.Common.Models.ParserConfiguration;
using CyberAlarm.SyslogRelay.Domain.Parsing.Errors;
using FluentResults;

namespace CyberAlarm.SyslogRelay.Domain.Parsing.LinuxNetfilter;

// Parses Linux netfilter kernel logs where action is encoded in a chain token
// and traffic fields are emitted as key/value pairs (SRC, DST, PROTO, SPT, DPT).
internal sealed class LinuxNetfilterParser : KeyValueParserBase<LinuxNetfilterParserConfig>
{
    private const string TcpFlagsKey = "TCP_FLAGS";

    [ThreadStatic]
    private static Dictionary<string, string>? _keyValueBuffer;

    private Regex? _actionRegex;

    protected override Result ProcessConfig(LinuxNetfilterParserConfig config)
    {
        if (config.ActionCaptureGroup < 1)
        {
            return Result.Fail("ActionCaptureGroup must be greater than 0.");
        }

        _actionRegex = new Regex(
            config.ActionExtractRegex,
            RegexOptions.Compiled | RegexOptions.CultureInvariant,
            TimeSpan.FromSeconds(1));

        return Result.Ok();
    }

    protected override Result<ParseResult> ParseLog(string log, LinuxNetfilterParserConfig config, out DeviceIdentity? device)
    {
        device = null;

        ArgumentNullException.ThrowIfNull(_actionRegex);

        var actionMatch = _actionRegex.Match(log);
        if (!actionMatch.Success || actionMatch.Groups.Count <= config.ActionCaptureGroup)
        {
            return new FormatError();
        }

        var keyValues = log.ParseKeyValues(GetBuffer());
        if (keyValues is null ||
            !keyValues.TryGetValueFrom(config.SourceIpKeys, out var sourceIp) ||
            (!keyValues.TryGetValueFrom(config.DestinationIpKeys, out var destinationIp) && !config.IsDestinationIpOptional) ||
            (!keyValues.TryGetValueFrom(config.SourcePortKeys, out var sourcePortValue) && !config.IsSourcePortOptional) ||
            (!keyValues.TryGetValueFrom(config.DestinationPortKeys, out var destinationPortValue) && !config.IsDestinationPortOptional) ||
            (!keyValues.TryGetValueFrom(config.ProtocolKeys, out var protocolValue) && !config.IsProtocolOptional))
        {
            return new UnparsableEventError();
        }

        var parseResult = ToParseResult(
            config,
            sourceIp,
            destinationIp,
            sourcePortValue,
            destinationPortValue,
            protocolValue,
            actionMatch.Groups[config.ActionCaptureGroup].Value,
            keyValues.ExtractDuration(config.DurationKeys, config.DurationIsSeconds),
            keyValues.ExtractBytes(config.TotalBytesKeys, config.SentBytesKeys, config.ReceivedBytesKeys));

        if (config.ConnectionStartKeys.Length > 0 && ExtractFlags(log) is { } flags)
        {
            keyValues[TcpFlagsKey] = flags;
        }

        return ConfiguredFields.Apply(parseResult, config, log, new DictionaryFieldSource(keyValues), out device);
    }

    // Netfilter writes TCP flags as bare words between WINDOW= and URGP= ("WINDOW=1024 SYN URGP=0"), so there is no key to
    // read. They are exposed as the TCP_FLAGS field for a pattern's connectionStartKeys.
    private static string? ExtractFlags(string log)
    {
        var start = log.IndexOf(" WINDOW=", StringComparison.Ordinal);
        if (start < 0)
        {
            return null;
        }

        var end = log.IndexOf(" URGP=", start, StringComparison.Ordinal);
        var tail = log.AsSpan(start, (end < 0 ? log.Length : end) - start);
        List<string>? found = null;
        foreach (var range in tail.Split(' '))
        {
            var token = tail[range];
            if (token.Equals("SYN", StringComparison.Ordinal) || token.Equals("ACK", StringComparison.Ordinal) ||
                token.Equals("FIN", StringComparison.Ordinal) || token.Equals("RST", StringComparison.Ordinal) ||
                token.Equals("PSH", StringComparison.Ordinal) || token.Equals("URG", StringComparison.Ordinal))
            {
                (found ??= []).Add(token.ToString());
            }
        }

        return found is null ? null : string.Join(' ', found);
    }

    private static Dictionary<string, string> GetBuffer()
    {
        _keyValueBuffer ??= new Dictionary<string, string>(32);
        _keyValueBuffer.Clear();
        return _keyValueBuffer;
    }
}
