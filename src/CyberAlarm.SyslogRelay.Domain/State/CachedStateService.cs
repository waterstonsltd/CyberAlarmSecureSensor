using Microsoft.Extensions.Logging;

namespace CyberAlarm.SyslogRelay.Domain.State;

internal sealed class CachedStateService(IStateService innerService, ILogger<CachedStateService> logger) : IStateService, IDisposable
{
    private readonly IStateService _innerService = innerService;
    private readonly ILogger<CachedStateService> _logger = logger;

    // Serialises reads that fill the cache and all writes, so that an update is applied to the latest
    // state and two concurrent updates cannot overwrite each other.
    private readonly SemaphoreSlim _lock = new(1, 1);

    private RelayState? _cachedState;

    public void Dispose() => _lock.Dispose();

    public async Task<RelayState> GetStateAsync(CancellationToken cancellationToken)
    {
        var cachedState = _cachedState;
        if (cachedState != null)
        {
            _logger.LogDebug("Returning cached state.");
            return cachedState;
        }

        await _lock.WaitAsync(cancellationToken);
        try
        {
            _cachedState ??= await _innerService.GetStateAsync(cancellationToken);
            return _cachedState;
        }
        finally
        {
            _lock.Release();
        }
    }

    public async Task<RelayState> SetStateAsync(RelayState state, CancellationToken cancellationToken)
    {
        await _lock.WaitAsync(cancellationToken);
        try
        {
            _cachedState = await _innerService.SetStateAsync(state, cancellationToken);
            return _cachedState;
        }
        finally
        {
            _lock.Release();
        }
    }

    public async Task<RelayState> UpdateStateAsync(Func<RelayState, RelayState> updater, CancellationToken cancellationToken)
    {
        await _lock.WaitAsync(cancellationToken);
        try
        {
            _cachedState = _cachedState is null
                ? await _innerService.UpdateStateAsync(updater, cancellationToken)
                : await _innerService.SetStateAsync(updater(_cachedState), cancellationToken);

            return _cachedState;
        }
        finally
        {
            _lock.Release();
        }
    }
}
