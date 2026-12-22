using CyberAlarm.SyslogRelay.Domain.State;
using FluentResults;
using Microsoft.Extensions.Logging;

namespace CyberAlarm.SyslogRelay.Domain.Initialisation;

internal sealed class LoadStateActivity(IStateService stateService, ILogger<LoadStateActivity> logger) : IStartupActivity
{
    private readonly IStateService _stateService = stateService;
    private readonly ILogger<LoadStateActivity> _logger = logger;

    public async Task<Result> RunAsync(CancellationToken cancellationToken)
    {
        _logger.LogInformation("Load state.");
        var state = await _stateService.GetStateAsync(cancellationToken);

        if (state.IsUploadBlocked)
        {
            _logger.LogWarning(
                "The sensor was previously blocked from uploading by an older version. The block has been cleared and the sensor will retry uploads.");
            await _stateService.UpdateStateAsync(s => s with { IsUploadBlocked = false }, cancellationToken);
        }

        return Result.Ok();
    }
}
