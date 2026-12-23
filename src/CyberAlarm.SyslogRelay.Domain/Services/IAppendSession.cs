namespace CyberAlarm.SyslogRelay.Domain.Services;

/// <summary>
/// Appends NDJSON to many files without opening and closing each one per call: the most recently used files stay
/// open (a bounded number, each with its own buffer). A file must be closed before it is moved or deleted.
/// </summary>
public interface IAppendSession : IAsyncDisposable
{
    /// <summary>Appends the items to the file and returns the number of bytes written.</summary>
    Task<long> AppendAsync<T>(IEnumerable<T> items, string filePath, CancellationToken cancellationToken);

    /// <summary>Flushes and closes the file if it is open.</summary>
    ValueTask CloseAsync(string filePath);
}
