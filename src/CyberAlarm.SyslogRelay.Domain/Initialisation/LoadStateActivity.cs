using CyberAlarm.SyslogRelay.Domain.State;
using FluentResults;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace CyberAlarm.SyslogRelay.Domain.Initialisation;

internal sealed class LoadStateActivity(
    IStateService stateService,
    IOptions<RelayOptions> options,
    ILogger<LoadStateActivity> logger) : IStartupActivity
{
    private readonly IStateService _stateService = stateService;
    private readonly RelayOptions _options = options.Value;
    private readonly ILogger<LoadStateActivity> _logger = logger;

    public async Task<Result> RunAsync(CancellationToken cancellationToken)
    {
        _logger.LogInformation("Load state.");
        var state = await _stateService.GetStateAsync(cancellationToken);

        if (!string.Equals(state.LastRunVersion, _options.BuildVersion, StringComparison.Ordinal))
        {
            await _stateService.UpdateStateAsync(
                s => s with
                {
                    LastRunVersion = _options.BuildVersion,
                    StatusETag = string.Empty,
                },
                cancellationToken);

            if (Version.TryParse(state.LastRunVersion, out var previousVersion) &&
                Version.TryParse(_options.BuildVersion, out var currentVersion) &&
                currentVersion != previousVersion)
            {
                if (currentVersion < previousVersion)
                {
                    _logger.LogWarning(
                        "Relay downgraded from version '{PreviousVersion}' to '{CurrentVersion}'. Running an older version could cause data loss or other issues.",
                        state.LastRunVersion,
                        _options.BuildVersion);
                }
                else
                {
                    _logger.LogInformation(
                        "Relay upgraded from version '{PreviousVersion}' to '{CurrentVersion}'.",
                        state.LastRunVersion,
                        _options.BuildVersion);
                }
            }
            else
            {
                _logger.LogInformation(
                    "Relay is now running version '{CurrentVersion}'. Previous version: '{PreviousVersion}'.",
                    _options.BuildVersion,
                    state.LastRunVersion ?? "unknown");
            }
        }

        if (state.IsUploadBlocked)
        {
            _logger.LogWarning(
                "The sensor was previously blocked from uploading by an older version. The block has been cleared and the sensor will retry uploads.");
            await _stateService.UpdateStateAsync(s => s with { IsUploadBlocked = false }, cancellationToken);
        }

        return Result.Ok();
    }
}
