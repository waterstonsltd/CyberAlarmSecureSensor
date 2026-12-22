using CyberAlarm.SyslogRelay.Domain.Services;

namespace CyberAlarm.SyslogRelay.Domain.Tests.Builders;

/// <summary>An append session over a mocked file manager: every append goes to <c>AppendAndSaveItemsAsNdjson</c>.</summary>
internal sealed class PassThroughAppendSession(IFileManager fileManager) : IAppendSession
{
    public async Task<long> AppendAsync<T>(IEnumerable<T> items, string filePath, CancellationToken cancellationToken)
    {
        await fileManager.AppendAndSaveItemsAsNdjson(items, filePath, cancellationToken);
        return 0;
    }

    public ValueTask CloseAsync(string filePath) => ValueTask.CompletedTask;

    public ValueTask DisposeAsync() => ValueTask.CompletedTask;
}
