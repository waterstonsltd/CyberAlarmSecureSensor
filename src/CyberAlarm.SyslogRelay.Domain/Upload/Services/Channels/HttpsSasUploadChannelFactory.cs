using CyberAlarm.SyslogRelay.Domain.Services;
using Microsoft.Extensions.Logging;

namespace CyberAlarm.SyslogRelay.Domain.Upload.Services.Channels;

internal sealed class HttpsSasUploadChannelFactory(
    IHttpClientFactory httpClientFactory,
    IFileManager fileManager,
    UploadMetrics uploadMetrics,
    ILogger<HttpsSasUploadChannelFactory> logger)
    : IUploadChannelFactory
{
    public IUploadChannel Create(UploadContext context) =>
        new HttpsSasUploadChannel(
            httpClientFactory,
            context,
            fileManager,
            uploadMetrics,
            logger);
}
