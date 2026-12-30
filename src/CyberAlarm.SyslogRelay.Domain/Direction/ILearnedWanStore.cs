namespace CyberAlarm.SyslogRelay.Domain.Direction;

/// <summary>Saves and loads learned WANs.</summary>
internal interface ILearnedWanStore
{
    Task<LearnedWanSnapshot?> LoadAsync(CancellationToken cancellationToken);

    Task SaveAsync(LearnedWanSnapshot snapshot, CancellationToken cancellationToken);
}
