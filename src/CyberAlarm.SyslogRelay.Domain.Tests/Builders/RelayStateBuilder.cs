using CyberAlarm.SyslogRelay.Domain.State;

namespace CyberAlarm.SyslogRelay.Domain.Tests.Builders;

internal sealed class RelayStateBuilder
{
    private readonly string _statusETag = Guid.NewGuid().ToString();

    private bool _isRegistered = true;
    private bool _isUploadBlocked;
    private string _registrationToken = "1.x.x";
    private int _consecutiveUploadRejections;
    private DateTimeOffset? _uploadSuspendedUntil;
    private string? _lastUploadRejectionReason;

    public RelayState Build() => new(_isRegistered, _isUploadBlocked, _statusETag, _registrationToken)
    {
        ConsecutiveUploadRejections = _consecutiveUploadRejections,
        UploadSuspendedAt = _uploadSuspendedUntil?.AddHours(-1),
        UploadSuspendedUntil = _uploadSuspendedUntil,
        LastUploadRejectionReason = _lastUploadRejectionReason,
    };

    public RelayStateBuilder WithIsRegistered(bool isRegistered)
    {
        _isRegistered = isRegistered;
        return this;
    }

    public RelayStateBuilder WithIsUploadBlocked(bool isUploadBlocked)
    {
        _isUploadBlocked = isUploadBlocked;
        return this;
    }

    public RelayStateBuilder WithRegistrationToken(string registrationToken)
    {
        _registrationToken = registrationToken;
        return this;
    }

    public RelayStateBuilder WithConsecutiveUploadRejections(int consecutiveUploadRejections)
    {
        _consecutiveUploadRejections = consecutiveUploadRejections;
        return this;
    }

    public RelayStateBuilder WithUploadSuspension(
        DateTimeOffset until,
        string reason = "upload token request rejected with HTTP 403")
    {
        _uploadSuspendedUntil = until;
        _lastUploadRejectionReason = reason;
        if (_consecutiveUploadRejections == 0)
        {
            _consecutiveUploadRejections = 3;
        }

        return this;
    }
}
