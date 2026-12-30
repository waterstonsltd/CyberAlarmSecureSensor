namespace CyberAlarm.SyslogRelay.Domain.Upload.Services;

internal sealed class RandomJitterSource : IJitterSource
{
    public double NextDouble() => Random.Shared.NextDouble();
}
