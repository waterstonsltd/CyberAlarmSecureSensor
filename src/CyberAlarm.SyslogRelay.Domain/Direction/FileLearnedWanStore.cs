using CyberAlarm.SyslogRelay.Domain.Services;

namespace CyberAlarm.SyslogRelay.Domain.Direction;

/// <summary>Keeps learned WANs in <c>learned-wans.json</c> in the relay's data folder.</summary>
internal sealed class FileLearnedWanStore(IFileManager fileManager) : ILearnedWanStore
{
    public const string FileName = "learned-wans.json";

    private string FilePath => Path.Combine(fileManager.GetDataPath(), FileName);

    public async Task<LearnedWanSnapshot?> LoadAsync(CancellationToken cancellationToken) =>
        fileManager.Exists(FilePath)
            ? await fileManager.DeserialiseFromFileAsync<LearnedWanSnapshot>(FilePath, cancellationToken)
            : null;

    public Task SaveAsync(LearnedWanSnapshot snapshot, CancellationToken cancellationToken) =>
        fileManager.SerialiseToFileAsync(snapshot, FilePath, cancellationToken);
}
