using CyberAlarm.SyslogRelay.Common.Models;
using CyberAlarm.SyslogRelay.Domain.Parsing.Errors;
using FluentResults;

namespace CyberAlarm.SyslogRelay.Domain.Parsing.Zyxel;

internal sealed class ZyxelParser : IParser, IDeviceAwareParser
{
    private const string TrafficLogCategory = "Traffic Log";
    private const string DeviceIdKey = "devID";

    [ThreadStatic]
    private static Dictionary<string, string>? _keyValueBuffer;

    private ZyxelParserConfig? _config;

    public bool UseSyslogHostAsDevice => false;

    public Result Initialise(object? config)
    {
        try
        {
            _config = config.ParseConfig<ZyxelParserConfig>();
            return Result.FailIf(_config is null, "Failed to parse config.");
        }
        catch (Exception ex)
        {
            return Result.Fail(ex.Message);
        }
    }

    public Result<ParseResult> Parse(string log) => Parse(log, out _);

    public DeviceIdentity? FindDevice(string log) =>
        !string.IsNullOrEmpty(log) &&
        log.ParseKeyValues(GetBuffer()) is { } keyValues &&
        keyValues.TryGetValue(DeviceIdKey, out var deviceId) &&
        !string.IsNullOrWhiteSpace(deviceId)
            ? new(deviceId, DeviceIdSource.DeviceField)
            : null;

    public Result<ParseResult> Parse(string log, out DeviceIdentity? device)
    {
        ArgumentException.ThrowIfNullOrEmpty(log);
        ArgumentNullException.ThrowIfNull(_config);
        device = null;

        var keyValues = log.ParseKeyValues(GetBuffer());
        if (keyValues is null)
        {
            return new FormatError();
        }

        if (!TrySplitEndpoint(keyValues, "src", out var sourceIp, out var sourcePort) ||
            !TrySplitEndpoint(keyValues, "dst", out var destinationIp, out var destinationPort))
        {
            return new UnparsableEventError();
        }

        if (keyValues.TryGetValue(DeviceIdKey, out var deviceId) && !string.IsNullOrWhiteSpace(deviceId))
        {
            device = new(deviceId, DeviceIdSource.DeviceField);
        }

        keyValues.TryGetValue("protoID", out var protocolId);
        keyValues.TryGetValue("action", out var actionValue);
        keyValues.TryGetValue("cat", out var category);

        keyValues.TryGetValue("sourceTranslatedAddress", out var translatedSource);

        return new ParseResult(
            sourceIp,
            destinationIp,
            sourcePort,
            destinationPort,
            protocolId.ToProtocol(),
            ToAction(actionValue, category, _config),
            null,
            keyValues.ExtractBytes([], _config.SentBytesKeys, _config.ReceivedBytesKeys))
        {
            TranslatedSourceIp = string.IsNullOrWhiteSpace(translatedSource) ? null : translatedSource,
        };
    }

    private static Dictionary<string, string> GetBuffer()
    {
        _keyValueBuffer ??= [];
        _keyValueBuffer.Clear();
        return _keyValueBuffer;
    }

    // Zyxel formats endpoints as "ip:port"; IPv6 addresses contain several colons and are left whole.
    private static bool TrySplitEndpoint(Dictionary<string, string> keyValues, string key, out string ip, out int? port)
    {
        ip = string.Empty;
        port = null;

        if (!keyValues.TryGetValue(key, out var value) || string.IsNullOrEmpty(value))
        {
            return false;
        }

        var separator = value.IndexOf(':');
        if (separator < 0 || separator != value.LastIndexOf(':'))
        {
            ip = value;
            return true;
        }

        ip = value[..separator];
        port = value[(separator + 1)..].ToPort();
        return true;
    }

    private static EventAction ToAction(string? value, string? category, ZyxelParserConfig config)
    {
        if (string.IsNullOrEmpty(value))
        {
            // Traffic logs record sessions that were permitted, and carry no action field.
            return category == TrafficLogCategory ? EventAction.Allow : EventAction.Unknown;
        }

        if (config.AllowActionValues.Contains(value, StringComparer.OrdinalIgnoreCase))
        {
            return EventAction.Allow;
        }

        if (config.DenyActionValues.Contains(value, StringComparer.OrdinalIgnoreCase))
        {
            return EventAction.Deny;
        }

        if (config.DropActionValues.Contains(value, StringComparer.OrdinalIgnoreCase))
        {
            return EventAction.Drop;
        }

        return EventAction.Unknown;
    }
}
