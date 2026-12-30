using CyberAlarm.SyslogRelay.Common.Models;
using CyberAlarm.SyslogRelay.Common.Models.ParserConfiguration;
using CyberAlarm.SyslogRelay.Domain.Parsing.Errors;
using FluentResults;

namespace CyberAlarm.SyslogRelay.Domain.Parsing.WatchGuard;

internal abstract class WatchGuardParserBase : IParser, IDeviceAwareParser
{
    [ThreadStatic]
    private static Dictionary<string, string>? _keyValueBuffer;

    private WatchGuardParserConfig? _config;

    public bool UseSyslogHostAsDevice => false;

    public Result Initialise(object? config)
    {
        try
        {
            _config = config.ParseConfig<WatchGuardParserConfig>();
            return Result.FailIf(_config is null, "Failed to parse config.");
        }
        catch (Exception ex)
        {
            return Result.Fail(ex.Message);
        }
    }

    public Result<ParseResult> Parse(string log) => Parse(log, out _);

    public Result<ParseResult> Parse(string log, out DeviceIdentity? device)
    {
        ArgumentException.ThrowIfNullOrEmpty(log);
        ArgumentNullException.ThrowIfNull(_config);

        var result = ParseLog(log, _config);
        device = result.IsSuccess ? ParseDevice(log) : null;
        return result;
    }

    public DeviceIdentity? FindDevice(string log) => string.IsNullOrEmpty(log) ? null : ParseDevice(log);

    protected abstract Result<ParseResult> ParseLog(string log, WatchGuardParserConfig config);

    /// <summary>Reads the device fields the product logs on the line, if any.</summary>
    /// <param name="log">The line.</param>
    /// <returns>The device, or null.</returns>
    protected virtual DeviceIdentity? ParseDevice(string log) => null;

    protected static EventAction ToAction(string? value, WatchGuardParserConfig config)
    {
        if (string.IsNullOrEmpty(value))
        {
            return EventAction.Unknown;
        }

        if (config.AllowActionValues.Contains(value, StringComparer.OrdinalIgnoreCase))
        {
            return EventAction.Allow;
        }

        if (config.DenyActionValues.Contains(value, StringComparer.OrdinalIgnoreCase))
        {
            return EventAction.Deny;
        }

        return EventAction.Unknown;
    }

    protected static Dictionary<string, string>? ParseKeyValuesFromRegex(string log)
    {
        _keyValueBuffer ??= new Dictionary<string, string>();
        _keyValueBuffer.Clear();

        return log.ParseKeyValues(_keyValueBuffer);
    }
}
