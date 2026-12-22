using System.Buffers;
using System.Text.Json;

namespace CyberAlarm.SyslogRelay.Domain.Services;

internal static class NdjsonWriter
{
    private const byte LineFeed = 0x0A;
    private const int FlushThreshold = 65_536;

    /// <summary>Writes each item as one NDJSON line to the stream and returns the number of bytes written.</summary>
    public static async Task<long> WriteAsync<T>(Stream stream, IReadOnlyCollection<T> items, CancellationToken cancellationToken)
    {
        var buffer = new ArrayBufferWriter<byte>(initialCapacity: FlushThreshold);
        using var jsonWriter = new Utf8JsonWriter(buffer);
        long written = 0;

        foreach (var item in items)
        {
            JsonSerializer.Serialize(jsonWriter, item, SerializationOptions.Ndjson);

            // Append newline directly into the buffer to complete the NDJSON record.
            buffer.GetSpan(1)[0] = LineFeed;
            buffer.Advance(1);

            // Reset the writer state so the next item can start a new root JSON value.
            // This does not clear the buffer — written bytes are preserved.
            jsonWriter.Reset(buffer);

            // Flush in ~64KB batches to reduce async overhead and syscalls.
            if (buffer.WrittenCount >= FlushThreshold)
            {
                written += buffer.WrittenCount;
                await stream.WriteAsync(buffer.WrittenMemory, cancellationToken);
                buffer.Clear();
                jsonWriter.Reset(buffer);
            }
        }

        if (buffer.WrittenCount > 0)
        {
            written += buffer.WrittenCount;
            await stream.WriteAsync(buffer.WrittenMemory, cancellationToken);
        }

        return written;
    }
}
