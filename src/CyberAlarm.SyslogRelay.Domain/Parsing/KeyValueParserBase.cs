using System.Diagnostics.CodeAnalysis;
using System.Text.Json;
using CyberAlarm.SyslogRelay.Common.Models;
using CyberAlarm.SyslogRelay.Common.Models.ParserConfiguration;
using CyberAlarm.SyslogRelay.Domain.Parsing.Errors;
using FluentResults;

namespace CyberAlarm.SyslogRelay.Domain.Parsing;

internal abstract class KeyValueParserBase<TParserConfig> : IParser, IDeviceAwareParser
    where TParserConfig : ParserConfig
{
    private TParserConfig? _config;

    public bool UseSyslogHostAsDevice => _config?.UseSyslogHostAsDevice ?? false;

    public Result Initialise(object? config)
    {
        try
        {
            if (config is JsonElement configElement)
            {
                _config = configElement.Deserialize<TParserConfig>(SerializationOptions.ParserConfig);
            }
            else if (config is TParserConfig parsedConfig)
            {
                _config = parsedConfig;
            }

            if (_config is null)
            {
                return Result.Fail("Failed to parse config.");
            }

            if (ConfiguredFields.FindInvalidRule(_config) is { } invalidRule)
            {
                return Result.Fail(invalidRule);
            }

            return ProcessConfig(_config);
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

        return ParseLog(log, _config, out device);
    }

    public DeviceIdentity? FindDevice(string log) =>
        string.IsNullOrEmpty(log) || _config is null || _config.NoDeviceIfContaining.Any(m => log.Contains(m, StringComparison.Ordinal))
            ? null
            : FindDevice(log, _config);

    protected virtual Result ProcessConfig(TParserConfig config) => Result.Ok();

    protected virtual DeviceIdentity? FindDevice(string log, TParserConfig config) => null;

    protected abstract Result<ParseResult> ParseLog(string log, TParserConfig config, out DeviceIdentity? device);

    protected static Result<ParseResult> ParseKeyValues(Dictionary<string, string> keyValues, TParserConfig config, string log, out DeviceIdentity? device)
    {
        device = null;
        if (!keyValues.TryGetValueFrom(config.SourceIpKeys, out var sourceIp) ||
            (!keyValues.TryGetValueFrom(config.DestinationIpKeys, out var destinationIp) && !config.IsDestinationIpOptional) ||
            (!keyValues.TryGetValueFrom(config.SourcePortKeys, out var sourcePortValue) && !config.IsSourcePortOptional) ||
            (!keyValues.TryGetValueFrom(config.DestinationPortKeys, out var destinationPortValue) && !config.IsDestinationPortOptional) ||
            (!keyValues.TryGetValueFrom(config.ProtocolKeys, out var protocolValue) && !config.IsProtocolOptional) ||
            (!keyValues.TryGetValueFrom(config.ActionKeys, out var actionValue) && !config.IsActionOptional))
        {
            return new UnparsableEventError();
        }

        var duration = keyValues.ExtractDuration(config.DurationKeys, config.DurationIsSeconds);
        var bytes = keyValues.ExtractBytes(config.TotalBytesKeys, config.SentBytesKeys, config.ReceivedBytesKeys);

        var parseResult = ToParseResult(
            config,
            sourceIp,
            destinationIp,
            sourcePortValue,
            destinationPortValue,
            protocolValue,
            actionValue,
            duration,
            bytes);

        return ConfiguredFields.Apply(parseResult, config, log, new DictionaryFieldSource(keyValues), out device);
    }

    [SuppressMessage("Critical Code Smell", "S107:Methods should not have too many parameters", Justification = "All 9 parameters are distinct parsed network-event fields (source/dest IP, ports, protocol, action, duration, bytes) plus config for action resolution. A parameter object would add a type with no semantic meaning.")]
    protected static ParseResult ToParseResult(
        TParserConfig config,
        string sourceIp,
        string? destinationIp = null,
        string? sourcePort = null,
        string? destinationPort = null,
        string? protocol = null,
        string? action = null,
        TimeSpan? duration = null,
        long? bytes = null) =>
        new(
            sourceIp,
            destinationIp,
            sourcePort.ToPort(),
            destinationPort.ToPort(),
            protocol.ToProtocol(),
            ToAction(action, config),
            duration,
            bytes);

    protected static EventAction ToAction(string? value, TParserConfig config)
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

        if (config.DropActionValues.Contains(value, StringComparer.OrdinalIgnoreCase))
        {
            return EventAction.Drop;
        }

        if (config.CloseActionValues.Contains(value, StringComparer.OrdinalIgnoreCase))
        {
            return EventAction.Close;
        }

        if (config.ResetActionValues.Contains(value, StringComparer.OrdinalIgnoreCase))
        {
            return EventAction.Reset;
        }

        if (config.TimeoutActionValues.Contains(value, StringComparer.OrdinalIgnoreCase))
        {
            return EventAction.Timeout;
        }

        return EventAction.Unknown;
    }
}
