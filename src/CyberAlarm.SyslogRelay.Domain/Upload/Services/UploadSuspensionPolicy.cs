using CyberAlarm.SyslogRelay.Domain.State;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace CyberAlarm.SyslogRelay.Domain.Upload.Services;

/// <summary>
/// Suspends uploads for a time-limited, self-clearing period after repeated authentication rejections.
/// The first suspension lasts the initial period and each further rejected cycle doubles it up to the cap,
/// with a small random jitter so a fleet of sensors does not retry in step.
/// </summary>
internal sealed class UploadSuspensionPolicy(
    IStateService stateService,
    TimeProvider timeProvider,
    IJitterSource jitterSource,
    IOptions<UploadSuspensionOptions> options,
    ILogger<UploadSuspensionPolicy> logger) : IUploadSuspensionPolicy
{
    private const double JitterFraction = 0.1;

    private readonly IStateService _stateService = stateService;
    private readonly TimeProvider _timeProvider = timeProvider;
    private readonly IJitterSource _jitterSource = jitterSource;
    private readonly UploadSuspensionOptions _options = options.Value;
    private readonly ILogger<UploadSuspensionPolicy> _logger = logger;

    private TimeSpan MaximumSuspension => TimeSpan.FromMinutes(Math.Max(1, _options.UploadSuspensionMaximumMinutes));

    public async Task<UploadSuspension?> GetActiveSuspensionAsync(CancellationToken cancellationToken)
    {
        var state = await _stateService.GetStateAsync(cancellationToken);
        var now = _timeProvider.GetUtcNow();

        if (state.UploadSuspendedUntil is not { } until || until <= now)
        {
            return null;
        }

        // A suspension is never set to last longer than the cap, so one that ends later than that
        // means the system clock has changed since it was recorded. Bring it back within the cap so
        // a clock correction cannot leave the sensor suspended indefinitely.
        var latestAllowed = now + MaximumSuspension;
        if (until > latestAllowed)
        {
            _logger.LogWarning(
                "Upload suspension was due to end at {SuspendedUntil:u}, which is later than the maximum suspension allows. The system clock may have changed. The next attempt is now due at {NextAttemptUtc:u}.",
                until,
                latestAllowed);

            await _stateService.UpdateStateAsync(s => s with { UploadSuspendedUntil = latestAllowed }, cancellationToken);
            until = latestAllowed;
        }

        return new UploadSuspension(state.UploadSuspendedAt ?? until, until, state.LastUploadRejectionReason);
    }

    public async Task RecordRejectionAsync(string reason, CancellationToken cancellationToken)
    {
        var now = _timeProvider.GetUtcNow();
        var threshold = Math.Max(1, _options.UploadSuspensionRejectionThreshold);

        var newState = await _stateService.UpdateStateAsync(
            state =>
            {
                var rejectionCount = state.ConsecutiveUploadRejections + 1;
                var updated = state with
                {
                    ConsecutiveUploadRejections = rejectionCount,
                    LastUploadRejectionReason = reason,
                };

                if (rejectionCount < threshold)
                {
                    return updated;
                }

                return updated with
                {
                    UploadSuspendedAt = state.UploadSuspendedAt ?? now,
                    UploadSuspendedUntil = now + CalculateSuspension(rejectionCount - threshold),
                };
            },
            cancellationToken);

        var rejections = newState.ConsecutiveUploadRejections;
        var suspendedUntil = rejections >= threshold ? newState.UploadSuspendedUntil : null;

        if (suspendedUntil is null)
        {
            _logger.LogWarning(
                "Upload cycle rejected ({Reason}). {Rejections} of {Threshold} consecutive rejections before uploads are suspended.",
                reason,
                rejections,
                threshold);
            return;
        }

        _logger.LogWarning(
            "Uploads suspended after {Rejections} consecutive rejected cycles ({Reason}). The next attempt is due at {NextAttemptUtc:u}.",
            rejections,
            reason,
            suspendedUntil.Value);
    }

    public async Task RecordSuccessAsync(CancellationToken cancellationToken)
    {
        var state = await _stateService.GetStateAsync(cancellationToken);
        if (state.ConsecutiveUploadRejections == 0 && state.UploadSuspendedUntil is null)
        {
            return;
        }

        await _stateService.UpdateStateAsync(s => s.WithUploadSuspensionCleared(), cancellationToken);
        _logger.LogInformation("Upload succeeded: upload rejection count and suspension cleared.");
    }

    private TimeSpan CalculateSuspension(int doublings)
    {
        var initial = TimeSpan.FromMinutes(Math.Max(1, _options.UploadSuspensionInitialMinutes));
        var cap = MaximumSuspension;

        // Stop doubling once past the cap; also avoids overflow for large counts.
        var duration = initial;
        for (var i = 0; i < doublings && duration < cap; i++)
        {
            duration *= 2;
        }

        // Clamp before applying jitter, so sensors that have reached the cap still spread out.
        if (duration > cap)
        {
            duration = cap;
        }

        var jitter = 1 + (((_jitterSource.NextDouble() * 2) - 1) * JitterFraction);
        var jittered = duration * jitter;
        return jittered > cap ? cap : jittered;
    }
}
