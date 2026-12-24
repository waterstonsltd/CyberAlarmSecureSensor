using CyberAlarm.SyslogRelay.Domain.State;

namespace CyberAlarm.SyslogRelay.Domain.Tests.Builders;

internal sealed class InMemoryStateService(RelayState? initialState = null) : IStateService
{
    public RelayState State { get; private set; } = initialState ?? new RelayStateBuilder().Build();

    public Task<RelayState> GetStateAsync(CancellationToken cancellationToken) => Task.FromResult(State);

    public Task<RelayState> SetStateAsync(RelayState state, CancellationToken cancellationToken)
    {
        State = state;
        return Task.FromResult(State);
    }

    public Task<RelayState> UpdateStateAsync(Func<RelayState, RelayState> updater, CancellationToken cancellationToken)
    {
        State = updater(State);
        return Task.FromResult(State);
    }
}
