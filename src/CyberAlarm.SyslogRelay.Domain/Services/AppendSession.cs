namespace CyberAlarm.SyslogRelay.Domain.Services;

/// <summary>Keeps the most recently used append streams open, closing the least recently used beyond the limit.</summary>
internal sealed class AppendSession(int maxOpenFiles) : IAppendSession
{
    private readonly Dictionary<string, FileStream> _open = new(StringComparer.Ordinal);
    private readonly LinkedList<string> _recent = new();
    private readonly Dictionary<string, LinkedListNode<string>> _nodes = new(StringComparer.Ordinal);

    public async Task<long> AppendAsync<T>(IEnumerable<T> items, string filePath, CancellationToken cancellationToken)
    {
        var itemsList = items as IReadOnlyCollection<T> ?? items.ToList();
        if (itemsList.Count == 0)
        {
            return 0;
        }

        var stream = await GetStreamAsync(filePath);
        return await NdjsonWriter.WriteAsync(stream, itemsList, cancellationToken);
    }

    public async ValueTask CloseAsync(string filePath)
    {
        if (_open.Remove(filePath, out var stream))
        {
            _recent.Remove(_nodes[filePath]);
            _nodes.Remove(filePath);
            await stream.DisposeAsync();
        }
    }

    public async ValueTask DisposeAsync()
    {
        foreach (var stream in _open.Values)
        {
            await stream.DisposeAsync();
        }

        _open.Clear();
        _recent.Clear();
        _nodes.Clear();
    }

    private async ValueTask<FileStream> GetStreamAsync(string filePath)
    {
        if (_open.TryGetValue(filePath, out var existing))
        {
            var node = _nodes[filePath];
            _recent.Remove(node);
            _recent.AddFirst(node);
            return existing;
        }

        while (_open.Count >= maxOpenFiles)
        {
            await CloseAsync(_recent.Last!.Value);
        }

        Directory.CreateDirectory(Path.GetDirectoryName(filePath)!);
        var stream = new FileStream(filePath, FileMode.Append, FileAccess.Write, FileShare.None, bufferSize: 65_536, useAsync: true);
        _open[filePath] = stream;
        _nodes[filePath] = _recent.AddFirst(filePath);
        return stream;
    }
}
