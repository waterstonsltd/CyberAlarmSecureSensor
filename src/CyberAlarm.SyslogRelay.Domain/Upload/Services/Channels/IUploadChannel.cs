namespace CyberAlarm.SyslogRelay.Domain.Upload.Services.Channels;

internal enum UploadFileOutcome
{
    Uploaded,
    Failed,

    /// <summary>The file failed in a way that ends the cycle, without counting as an authentication rejection.</summary>
    FailedStop,
    Blocked,

    /// <summary>The server rejected the sensor's credentials. Ends the cycle and counts towards suspension.</summary>
    AuthenticationRejected,
    TryNextChannel,

    /// <summary>
    /// The channel's own credentials were rejected. Falls back to the next channel like
    /// <see cref="TryNextChannel"/>, and the channel is then skipped for a while rather than retried every cycle.
    /// </summary>
    TryNextChannelAuthenticationRejected,
}

internal interface IUploadChannel : IAsyncDisposable
{
    Task<UploadFileOutcome> UploadFileAsync(string localFile, string targetPath, CancellationToken cancellationToken);
}
