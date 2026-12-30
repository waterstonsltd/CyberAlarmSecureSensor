using CyberAlarm.SyslogRelay.Common.Models;

namespace CyberAlarm.SyslogRelay.Domain.Direction;

/// <summary>
/// The classifier's answer: the direction (null when unknown), the layer's name as uploaded, and the deciding layer
/// number for metrics and logs (not uploaded).
/// </summary>
internal sealed record DirectionDecision(EventDirection? Direction, DirectionSource? Source, int Layer)
{
    public static readonly DirectionDecision Unknown = new(null, null, DirectionClassifier.AddressTestLayer);
}
