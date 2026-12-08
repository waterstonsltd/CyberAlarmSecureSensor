using CyberAlarm.SyslogRelay.Common.Status.Models;
using CyberAlarm.SyslogRelay.Domain.State;
using CyberAlarm.SyslogRelay.Domain.Tests;
using CyberAlarm.SyslogRelay.Domain.Tests.Builders;
using CyberAlarm.SyslogRelay.Domain.Upload.Services;
using CyberAlarm.SyslogRelay.Domain.Upload.Services.Channels;
using CyberAlarm.SyslogRelay.Tests.Common;
using Microsoft.Extensions.Logging;
using NSubstitute.ExceptionExtensions;
using Renci.SshNet.Common;
using System.Net;
using System.Net.Sockets;

namespace CyberAlarm.SyslogRelay.Domain.Tests.Upload.Services;

public sealed class SecureUploaderTests
{
    private readonly SecureUploaderBuilder _builder;
    private const string _uploadFolderName = "upload";
    private const string ValidTokenJson =
        """{"sasUri":"https://testaccount.blob.core.windows.net/container?sv=test","expiresAt":"2030-01-01T00:00:00Z"}""";

    public SecureUploaderTests()
    {
        _builder = new SecureUploaderBuilder();
    }

    private void ArrangeSasOnlyUpload()
    {
        _builder.FileManager
            .ListFilesInDirectory(Arg.Any<string>())
            .Returns(["file1.calr"]);
        _builder.FileManager
            .LoadFromFileAsync(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(Array.Empty<byte>());
        _builder.SecureFtpClient
            .UploadFileAsync(Arg.Any<Stream>(), Arg.Any<string>(), Arg.Any<CancellationToken>())
            .ThrowsAsync(new SshOperationTimeoutException("simulated timeout"));
    }

    [Fact]
    public async Task GetsInputFolder()
    {
        var systemUnderTest = _builder.Build();

        await systemUnderTest.UploadFilesAsync(CancellationToken.None);

        _builder.FileManager.Received().GetUploadFolder();
    }

    [Fact]
    public async Task ListsFilesInInputFolder()
    {
        _builder.FileManager
            .GetUploadFolder()
            .Returns(_uploadFolderName);
        var systemUnderTest = _builder.Build();

        await systemUnderTest.UploadFilesAsync(CancellationToken.None);

        _builder.FileManager
            .Received()
            .ListFilesInDirectory(_uploadFolderName);
    }

    [Theory]
    [InlineData(new string[] { }, 0)]
    [InlineData(new string[] { "one file" }, 1)]
    [InlineData(new string[] { "one file", "two files" }, 1)]
    public async Task CreatesSecureFtpClientIfThereAreFilesToUpload(string[] files, int expectedCreationCount)
    {
        _builder.FileManager
            .ListFilesInDirectory(Arg.Any<string>())
            .Returns(files);
        _builder.RsaKeyProvider
            .GetPrivateKeyPem(Arg.Any<CancellationToken>())
            .Returns("test private key");
        var systemUnderTest = _builder
            .WithStorageAccounts(new Dictionary<string, string>
            {
                ["bucket1"] = "ftptestserver1",
                ["bucket2"] = "ftptestserver2",
                ["bucket3"] = "ftptestserver3"
            })
            .WithOptions(new RelayOptions
            {
                RegistrationToken = "bucket1.testUserName.token"
            })
            .WithHostFingerprint("test host fingerprint")
            .Build();

        await systemUnderTest.UploadFilesAsync(CancellationToken.None);

        _builder.SftpChannelFactory
            .Received(expectedCreationCount)
            .Create(Arg.Is<UploadContext>(ctx =>
                ctx.TargetServer == "ftptestserver1.blob.core.windows.net" &&
                ctx.UserName == "ftptestserver1.testUserName" &&
                ctx.PrivateKeyPem == "test private key" &&
                ctx.Status.HostFingerprint == "test host fingerprint"));
    }

    [Fact]
    public async Task LogsIfNoFilesToUpload()
    {
        _builder.FileManager
            .ListFilesInDirectory(Arg.Any<string>())
            .Returns([]);
        var systemUnderTest = _builder.Build();

        await systemUnderTest.UploadFilesAsync(CancellationToken.None);

        var logs = _builder.Logger.ReceivedLogs();
        Assert.Contains(logs, log => log.LogLevel == LogLevel.Information && log.Message == "No files to upload");
    }

    [Theory]
    [InlineData(new string[] { }, 0)]
    [InlineData(new string[] { "one file" }, 1)]
    [InlineData(new string[] { "one file", "two files" }, 1)]
    public async Task ConnectsToFtpClientOnceIfThereAreFilesToUpload(string[] files, int expectedConnectCount)
    {
        _builder.FileManager
            .ListFilesInDirectory(Arg.Any<string>())
            .Returns(files);
        var systemUnderTest = _builder.Build();

        await systemUnderTest.UploadFilesAsync(CancellationToken.None);

        _builder.SecureFtpClient
            .Received(expectedConnectCount)
            .Connect();
    }

    [Fact]
    public async Task ReadsEachFile()
    {
        _builder.FileManager
            .GetUploadFolder()
            .Returns(_uploadFolderName);
        _builder.FileManager
            .ListFilesInDirectory(Arg.Any<string>())
            .Returns(["file1.calr"]);
        var systemUnderTest = _builder.Build();
        var cancellationTokenSource = new CancellationTokenSource();

        await systemUnderTest.UploadFilesAsync(cancellationTokenSource.Token);

        _builder.FileManager
            .Received()
            .OpenStreamFromFile("file1.calr", cancellationTokenSource.Token);
    }

    [Fact]
    public async Task UploadsEachFile()
    {
        _builder.FileManager
            .ListFilesInDirectory(Arg.Any<string>())
            .Returns(["file1.calr"]);
        var mockFile = new MemoryStream();
        _builder.FileManager
            .OpenStreamFromFile(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(mockFile);
        var cancellationTokenSource = new CancellationTokenSource();
        var systemUnderTest = _builder.Build();

        await systemUnderTest.UploadFilesAsync(cancellationTokenSource.Token);

        await _builder.SecureFtpClient
            .Received()
            .UploadFileAsync(mockFile, "file1.calr", cancellationTokenSource.Token);
    }

    [Fact]
    public async Task DisposesFileStream()
    {
        _builder.FileManager
            .ListFilesInDirectory(Arg.Any<string>())
            .Returns(["file1.calr"]);
        var mockFileStream = new MockFileStream();
        _builder.FileManager
            .OpenStreamFromFile(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(mockFileStream);
        var systemUnderTest = _builder.Build();

        await systemUnderTest.UploadFilesAsync(CancellationToken.None);

        Assert.True(mockFileStream.IsDisposed);
    }

    [Theory]
    [InlineData(typeof(SshException))]
    [InlineData(typeof(SshConnectionException))]
    public async Task RetriesIfTheUploadFails(Type exceptionType)
    {
        _builder.FileManager
            .ListFilesInDirectory(Arg.Any<string>())
            .Returns(["file1.calr"]);
        _builder.SecureFtpClient
            .When(client => client.UploadFileAsync(Arg.Any<Stream>(), Arg.Any<string>(), Arg.Any<CancellationToken>()))
            .Do(Callback.First(call => throw (Exception)Activator.CreateInstance(exceptionType)!));

        var systemUnderTest = _builder.Build();

        await systemUnderTest.UploadFilesAsync(CancellationToken.None);

        await _builder.SecureFtpClient
            .Received(2)
            .UploadFileAsync(Arg.Any<Stream>(), Arg.Any<string>(), Arg.Any<CancellationToken>());
    }

    [Theory]
    [InlineData(new string[] { }, 0)]
    [InlineData(new string[] { "one file" }, 1)]
    [InlineData(new string[] { "one file", "two files" }, 1)]
    public async Task DisconnectsFromFtpClientOnceIfThereAreFilesToUpload(string[] files, int expectedDisconnectCount)
    {
        _builder.FileManager
            .ListFilesInDirectory(Arg.Any<string>())
            .Returns(files);
        var systemUnderTest = _builder.Build();

        await systemUnderTest.UploadFilesAsync(CancellationToken.None);

        _builder.SecureFtpClient
            .Received(expectedDisconnectCount)
            .Disconnect();
    }

    [Fact]
    public async Task DoesNotAttemptToDisconnectIfAllUploadsFailedAndDisconnected()
    {
        _builder.FileManager
            .ListFilesInDirectory(Arg.Any<string>())
            .Returns(["file1.calr"]);
        _builder.SecureFtpClient
            .When(client => client.UploadFileAsync(Arg.Any<Stream>(), Arg.Any<string>(), Arg.Any<CancellationToken>()))
            .Do(call =>
            {
                _builder.IsClientConnected = false;
                throw new SshException("Test exception with disconnect");
            });
        var systemUnderTest = _builder.Build();

        await systemUnderTest.UploadFilesAsync(CancellationToken.None);

        _builder.SecureFtpClient
            .Received(0)
            .Disconnect();
    }

    [Fact]
    public async Task SshAuthenticationFailure_should_fall_back_to_https_and_reset_rejection_count()
    {
        // Arrange
        _builder.WithState(new RelayStateBuilder().WithConsecutiveUploadRejections(2).Build());
        _builder.FileManager
            .ListFilesInDirectory(Arg.Any<string>())
            .Returns(["file1.calr"]);
        _builder.FileManager
            .LoadFromFileAsync(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(Array.Empty<byte>());
        _builder.SecureFtpClient
            .UploadFileAsync(Arg.Any<Stream>(), Arg.Any<string>(), Arg.Any<CancellationToken>())
            .ThrowsAsync(new SshAuthenticationException("auth failure"));
        _builder.WithHttpResponse(HttpStatusCode.OK, ValidTokenJson);
        _builder.WithHttpResponse(HttpStatusCode.Created);
        var systemUnderTest = _builder.Build();

        // Act
        var result = await systemUnderTest.UploadFilesAsync(CancellationToken.None);

        // Assert
        Assert.Equal(1, result.FilesUploaded);
        Assert.Equal(0, _builder.StateService.State.ConsecutiveUploadRejections);
        Assert.False(_builder.StateService.State.IsUploadBlocked);
    }

    [Fact]
    public async Task FallsBackToSasWhenSftpThrowsSshConnectionException()
    {
        _builder.FileManager.GetUploadFolder().Returns(_uploadFolderName);
        _builder.FileManager
            .ListFilesInDirectory(Arg.Any<string>())
            .Returns(["file1.calr"]);
        _builder.FileManager
            .LoadFromFileAsync(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(Array.Empty<byte>());
        _builder.SecureFtpClient
            .UploadFileAsync(Arg.Any<Stream>(), Arg.Any<string>(), Arg.Any<CancellationToken>())
            .ThrowsAsync(new SshConnectionException("An existing connection was forcibly closed by the remote host."));
        _builder.WithHttpResponse(
            HttpStatusCode.OK,
            """{"sasUri":"https://testaccount.blob.core.windows.net/container?sv=test","expiresAt":"2030-01-01T00:00:00Z"}""");
        _builder.WithHttpResponse(HttpStatusCode.Created);

        var systemUnderTest = _builder.Build();

        await systemUnderTest.UploadFilesAsync(CancellationToken.None);

        _builder.FileManager.Received().Delete("file1.calr");
    }

    [Fact]
    public async Task LogsWarningWhenFallingBackToSasDueToSshConnectionException()
    {
        _builder.FileManager.GetUploadFolder().Returns(_uploadFolderName);
        _builder.FileManager
            .ListFilesInDirectory(Arg.Any<string>())
            .Returns(["file1.calr"]);
        _builder.FileManager
            .LoadFromFileAsync(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(Array.Empty<byte>());
        _builder.SecureFtpClient
            .UploadFileAsync(Arg.Any<Stream>(), Arg.Any<string>(), Arg.Any<CancellationToken>())
            .ThrowsAsync(new SshConnectionException("An existing connection was forcibly closed by the remote host."));
        _builder.WithHttpResponse(
            HttpStatusCode.OK,
            """{"sasUri":"https://testaccount.blob.core.windows.net/container?sv=test","expiresAt":"2030-01-01T00:00:00Z"}""");
        _builder.WithHttpResponse(HttpStatusCode.Created);

        var systemUnderTest = _builder.Build();

        await systemUnderTest.UploadFilesAsync(CancellationToken.None);

        var logs = _builder.Logger.ReceivedLogs();
        Assert.Contains(logs, log => log.LogLevel == LogLevel.Warning && (log.Message ?? string.Empty).Contains("Switching to next channel"));
    }

    [Fact]
    public async Task DisposesFtpClient()
    {
        _builder.FileManager
            .ListFilesInDirectory(Arg.Any<string>())
            .Returns(["file1.calr"]);
        var systemUnderTest = _builder.Build();

        await systemUnderTest.UploadFilesAsync(CancellationToken.None);

        _builder.SecureFtpClient
            .Received()
            .Dispose();
    }

    [Fact]
    public async Task DeletesFilesOnceUploaded()
    {
        _builder.FileManager
            .ListFilesInDirectory(Arg.Any<string>())
            .Returns(["file1.calr"]);
        var systemUnderTest = _builder.Build();

        await systemUnderTest.UploadFilesAsync(CancellationToken.None);

        _builder.FileManager
            .Received()
            .Delete("file1.calr");
    }

    [Fact]
    public async Task LogsErrorsUploading()
    {
        _builder.FileManager
            .ListFilesInDirectory(Arg.Any<string>())
            .Returns(["source1/file1.calr"]);
        _builder.SecureFtpClient
            .When(client => client.UploadFileAsync(Arg.Any<Stream>(), Arg.Any<string>(), Arg.Any<CancellationToken>()))
            .Do(_ => throw new SshException("Error uploading file"));
        var systemUnderTest = _builder.Build();

        await systemUnderTest.UploadFilesAsync(CancellationToken.None);

        var logs = _builder.Logger.ReceivedLogs();
        Assert.Contains(logs,
            log => log.LogLevel == LogLevel.Error && log.Message == $"Error uploading source1/file1.calr");
    }

    [Fact]
    public async Task RespectsCancellationToken()
    {
        _builder.FileManager
            .ListFilesInDirectory(Arg.Any<string>())
            .Returns(["file1.calr"]);
        var systemUnderTest = _builder.Build();
        var cancellationTokenSource = new CancellationTokenSource();
        cancellationTokenSource.Cancel();

        var activityTask = systemUnderTest.UploadFilesAsync(cancellationTokenSource.Token);

        await Assert.ThrowsAsync<OperationCanceledException>(() => activityTask);
    }

    [Fact]
    public async Task PassesBothFingerprintsToFtpClientWhenSecondaryIsSet()
    {
        _builder.FileManager
            .ListFilesInDirectory(Arg.Any<string>())
            .Returns(["file1.calr"]);
        _builder.RsaKeyProvider
            .GetPrivateKeyPem(Arg.Any<CancellationToken>())
            .Returns("test private key");
        var systemUnderTest = _builder
            .WithHostFingerprint("primary fingerprint")
            .WithSecondaryHostFingerprint("secondary fingerprint")
            .Build();

        await systemUnderTest.UploadFilesAsync(CancellationToken.None);

        _builder.SftpChannelFactory
            .Received(1)
            .Create(Arg.Is<UploadContext>(ctx =>
                ctx.Status.HostFingerprint == "primary fingerprint" &&
                ctx.Status.SecondaryHostFingerprint == "secondary fingerprint"));
    }

    // ─── HTTPS SAS fallback tests ────────────────────────────────────────────

    [Fact]
    public async Task FallsBackToSasWhenSftpTimesOut()
    {
        _builder.FileManager.GetUploadFolder().Returns(_uploadFolderName);
        _builder.FileManager
            .ListFilesInDirectory(Arg.Any<string>())
            .Returns(["file1.calr"]);
        _builder.FileManager
            .LoadFromFileAsync(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(Array.Empty<byte>());
        _builder.SecureFtpClient
            .UploadFileAsync(Arg.Any<Stream>(), Arg.Any<string>(), Arg.Any<CancellationToken>())
            .ThrowsAsync(new SshOperationTimeoutException("simulated timeout"));
        _builder.WithHttpResponse(
            HttpStatusCode.OK,
            """{"sasUri":"https://testaccount.blob.core.windows.net/container?sv=test","expiresAt":"2030-01-01T00:00:00Z"}""");
        _builder.WithHttpResponse(HttpStatusCode.Created);

        var systemUnderTest = _builder.Build();

        await systemUnderTest.UploadFilesAsync(CancellationToken.None);

        _builder.FileManager.Received().Delete("file1.calr");
    }

    [Fact]
    public async Task LogsWarningWhenFallingBackToSas()
    {
        _builder.FileManager.GetUploadFolder().Returns(_uploadFolderName);
        _builder.FileManager
            .ListFilesInDirectory(Arg.Any<string>())
            .Returns(["file1.calr"]);
        _builder.FileManager
            .LoadFromFileAsync(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(Array.Empty<byte>());
        _builder.SecureFtpClient
            .UploadFileAsync(Arg.Any<Stream>(), Arg.Any<string>(), Arg.Any<CancellationToken>())
            .ThrowsAsync(new SshOperationTimeoutException("simulated timeout"));
        _builder.WithHttpResponse(
            HttpStatusCode.OK,
            """{"sasUri":"https://testaccount.blob.core.windows.net/container?sv=test","expiresAt":"2030-01-01T00:00:00Z"}""");
        _builder.WithHttpResponse(HttpStatusCode.Created);

        var systemUnderTest = _builder.Build();

        await systemUnderTest.UploadFilesAsync(CancellationToken.None);

        var logs = _builder.Logger.ReceivedLogs();
        Assert.Contains(logs, log => log.LogLevel == LogLevel.Warning && (log.Message ?? string.Empty).Contains("Switching to next channel"));
    }

    [Fact]
    public async Task FallsBackToSasWhenSftpConnectThrowsSocketException()
    {
        _builder.FileManager.GetUploadFolder().Returns(_uploadFolderName);
        _builder.FileManager
            .ListFilesInDirectory(Arg.Any<string>())
            .Returns(["file1.calr"]);
        _builder.FileManager
            .LoadFromFileAsync(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(Array.Empty<byte>());
        _builder.SecureFtpClient
            .When(c => c.Connect())
            .Do(_ => throw new SocketException(10060));
        _builder.WithHttpResponse(
            HttpStatusCode.OK,
            """{"sasUri":"https://testaccount.blob.core.windows.net/container?sv=test","expiresAt":"2030-01-01T00:00:00Z"}""");
        _builder.WithHttpResponse(HttpStatusCode.Created);

        var systemUnderTest = _builder.Build();

        await systemUnderTest.UploadFilesAsync(CancellationToken.None);

        _builder.FileManager.Received().Delete("file1.calr");
    }

    [Fact]
    public async Task LogsWarningWhenFallingBackToSasDueToSocketException()
    {
        _builder.FileManager.GetUploadFolder().Returns(_uploadFolderName);
        _builder.FileManager
            .ListFilesInDirectory(Arg.Any<string>())
            .Returns(["file1.calr"]);
        _builder.FileManager
            .LoadFromFileAsync(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(Array.Empty<byte>());
        _builder.SecureFtpClient
            .When(c => c.Connect())
            .Do(_ => throw new SocketException(10060));
        _builder.WithHttpResponse(
            HttpStatusCode.OK,
            """{"sasUri":"https://testaccount.blob.core.windows.net/container?sv=test","expiresAt":"2030-01-01T00:00:00Z"}""");
        _builder.WithHttpResponse(HttpStatusCode.Created);

        var systemUnderTest = _builder.Build();

        await systemUnderTest.UploadFilesAsync(CancellationToken.None);

        var logs = _builder.Logger.ReceivedLogs();
        Assert.Contains(logs, log => log.LogLevel == LogLevel.Warning && (log.Message ?? string.Empty).Contains("Switching to next channel"));
    }

    [Fact]
    public async Task SingleTokenApi403_should_not_suspend_or_block_uploads()
    {
        // Arrange
        ArrangeSasOnlyUpload();
        _builder.WithHttpResponse(HttpStatusCode.Forbidden);
        var systemUnderTest = _builder.Build();

        // Act
        await systemUnderTest.UploadFilesAsync(CancellationToken.None);

        // Assert
        var state = _builder.StateService.State;
        Assert.False(state.IsUploadBlocked);
        Assert.Null(state.UploadSuspendedUntil);
        Assert.Equal(1, state.ConsecutiveUploadRejections);
    }

    [Fact]
    public async Task ThreeRejectedCycles_should_suspend_for_initial_period_then_double_and_cap()
    {
        // Arrange
        ArrangeSasOnlyUpload();
        var systemUnderTest = _builder.Build();

        // Act
        var suspensionDurations = new List<TimeSpan>();
        for (var cycle = 1; cycle <= 10; cycle++)
        {
            _builder.WithHttpResponse(HttpStatusCode.Forbidden);
            await systemUnderTest.UploadFilesAsync(CancellationToken.None);

            var until = _builder.StateService.State.UploadSuspendedUntil;
            if (until is not null)
            {
                suspensionDurations.Add(until.Value - _builder.TimeProvider.GetUtcNow());
                _builder.TimeProvider.Advance(until.Value - _builder.TimeProvider.GetUtcNow());
            }
        }

        // Assert
        Assert.Equal(
            [
                TimeSpan.FromMinutes(60),
                TimeSpan.FromMinutes(120),
                TimeSpan.FromMinutes(240),
                TimeSpan.FromMinutes(480),
                TimeSpan.FromMinutes(960),
                TimeSpan.FromMinutes(1440),
                TimeSpan.FromMinutes(1440),
                TimeSpan.FromMinutes(1440),
            ],
            suspensionDurations);
    }

    [Fact]
    public async Task SeveralRejectedFilesInOneCycle_should_count_as_one_rejection()
    {
        // Arrange
        _builder.FileManager
            .ListFilesInDirectory(Arg.Any<string>())
            .Returns(["file1.calr", "file2.calr", "file3.calr"]);
        _builder.SecureFtpClient
            .UploadFileAsync(Arg.Any<Stream>(), Arg.Any<string>(), Arg.Any<CancellationToken>())
            .ThrowsAsync(new SshOperationTimeoutException("simulated timeout"));
        _builder.WithHttpResponse(HttpStatusCode.Forbidden);
        var systemUnderTest = _builder.Build();

        // Act
        await systemUnderTest.UploadFilesAsync(CancellationToken.None);

        // Assert
        Assert.Equal(1, _builder.StateService.State.ConsecutiveUploadRejections);
    }

    [Fact]
    public async Task SuspendedCycle_should_skip_upload_and_make_no_channel_or_network_calls()
    {
        // Arrange
        ArrangeSasOnlyUpload();
        _builder.WithState(new RelayStateBuilder()
            .WithUploadSuspension(_builder.TimeProvider.GetUtcNow().AddMinutes(30))
            .Build());
        var systemUnderTest = _builder.Build();

        // Act
        var result = await systemUnderTest.UploadFilesAsync(CancellationToken.None);

        // Assert
        Assert.Equal(UploadResult.Suspended, result);
        Assert.True(result.UploadsSuspended);
        Assert.False(result.HasUploads);
        _builder.SftpChannelFactory.DidNotReceive().Create(Arg.Any<UploadContext>());
        _builder.HttpsSasChannelFactory.DidNotReceive().Create(Arg.Any<UploadContext>());
        Assert.Empty(_builder.HttpMessageHandler.CapturedRequests);
        await _builder.SecureFtpClient.DidNotReceiveWithAnyArgs().UploadFileAsync(default!, default!, default);
        var logs = _builder.Logger.ReceivedLogs();
        Assert.Single(logs, log => log.LogLevel == LogLevel.Warning && (log.Message ?? string.Empty).Contains("suspended"));
    }

    [Fact]
    public async Task ExpiredSuspension_should_allow_the_next_cycle_to_upload_and_clear_state()
    {
        // Arrange
        ArrangeSasOnlyUpload();
        var systemUnderTest = _builder.Build();
        for (var cycle = 0; cycle < 3; cycle++)
        {
            _builder.WithHttpResponse(HttpStatusCode.Forbidden);
            await systemUnderTest.UploadFilesAsync(CancellationToken.None);
        }

        var suspendedUntil = _builder.StateService.State.UploadSuspendedUntil;
        Assert.NotNull(suspendedUntil);
        _builder.WithHttpResponse(HttpStatusCode.OK, ValidTokenJson);
        _builder.WithHttpResponse(HttpStatusCode.Created);

        // Act
        var duringSuspension = await systemUnderTest.UploadFilesAsync(CancellationToken.None);
        _builder.TimeProvider.Advance(suspendedUntil.Value - _builder.TimeProvider.GetUtcNow());
        var afterSuspension = await systemUnderTest.UploadFilesAsync(CancellationToken.None);

        // Assert
        Assert.False(duringSuspension.HasUploads);
        Assert.Equal(1, afterSuspension.FilesUploaded);
        var state = _builder.StateService.State;
        Assert.Equal(0, state.ConsecutiveUploadRejections);
        Assert.Null(state.UploadSuspendedUntil);
    }

    [Fact]
    public async Task SuccessfulUpload_should_clear_count_and_suspension()
    {
        // Arrange
        ArrangeSasOnlyUpload();
        _builder.WithState(new RelayStateBuilder()
            .WithConsecutiveUploadRejections(5)
            .WithUploadSuspension(_builder.TimeProvider.GetUtcNow().AddMinutes(-1))
            .Build());
        _builder.WithHttpResponse(HttpStatusCode.OK, ValidTokenJson);
        _builder.WithHttpResponse(HttpStatusCode.Created);
        var systemUnderTest = _builder.Build();

        // Act
        await systemUnderTest.UploadFilesAsync(CancellationToken.None);

        // Assert
        var state = _builder.StateService.State;
        Assert.Equal(0, state.ConsecutiveUploadRejections);
        Assert.Null(state.UploadSuspendedUntil);
        Assert.Null(state.UploadSuspendedAt);
        Assert.Null(state.LastUploadRejectionReason);
    }

    [Fact]
    public async Task SftpAuthenticationFailure_followed_by_https_token_403_should_count_as_one_rejection()
    {
        // Arrange
        _builder.FileManager
            .ListFilesInDirectory(Arg.Any<string>())
            .Returns(["file1.calr"]);
        _builder.SecureFtpClient
            .UploadFileAsync(Arg.Any<Stream>(), Arg.Any<string>(), Arg.Any<CancellationToken>())
            .ThrowsAsync(new SshAuthenticationException("auth failure"));
        _builder.WithHttpResponse(HttpStatusCode.Forbidden);
        var systemUnderTest = _builder.Build();

        // Act
        await systemUnderTest.UploadFilesAsync(CancellationToken.None);

        // Assert
        Assert.Equal(1, _builder.StateService.State.ConsecutiveUploadRejections);
    }

    [Fact]
    public async Task SftpAuthenticationFailure_without_https_rejection_should_not_count_as_rejection()
    {
        // Arrange
        _builder.FileManager
            .ListFilesInDirectory(Arg.Any<string>())
            .Returns(["file1.calr"]);
        _builder.SecureFtpClient
            .UploadFileAsync(Arg.Any<Stream>(), Arg.Any<string>(), Arg.Any<CancellationToken>())
            .ThrowsAsync(new SshAuthenticationException("auth failure"));
        _builder.WithHttpResponse(HttpStatusCode.InternalServerError);
        var systemUnderTest = _builder.Build();

        // Act
        await systemUnderTest.UploadFilesAsync(CancellationToken.None);

        // Assert
        Assert.Equal(0, _builder.StateService.State.ConsecutiveUploadRejections);
    }

    [Fact]
    public async Task SftpAuthenticationFailure_should_pass_over_sftp_on_later_cycles_until_the_skip_period_ends()
    {
        // Arrange
        _builder.FileManager
            .ListFilesInDirectory(Arg.Any<string>())
            .Returns(["file1.calr"]);
        _builder.FileManager
            .LoadFromFileAsync(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(Array.Empty<byte>());
        _builder.SecureFtpClient
            .UploadFileAsync(Arg.Any<Stream>(), Arg.Any<string>(), Arg.Any<CancellationToken>())
            .ThrowsAsync(new SshAuthenticationException("auth failure"));
        var systemUnderTest = _builder.Build();

        // Act
        for (var cycle = 0; cycle < 3; cycle++)
        {
            _builder.WithHttpResponse(HttpStatusCode.OK, ValidTokenJson);
            _builder.WithHttpResponse(HttpStatusCode.Created);
            await systemUnderTest.UploadFilesAsync(CancellationToken.None);
            _builder.TimeProvider.Advance(TimeSpan.FromHours(1));
        }

        var sftpChannelsWhileSkipped = _builder.SftpChannelFactory.ReceivedCalls().Count();

        _builder.TimeProvider.Advance(TimeSpan.FromHours(24));
        _builder.WithHttpResponse(HttpStatusCode.OK, ValidTokenJson);
        _builder.WithHttpResponse(HttpStatusCode.Created);
        await systemUnderTest.UploadFilesAsync(CancellationToken.None);

        // Assert
        Assert.Equal(1, sftpChannelsWhileSkipped);
        Assert.Equal(2, _builder.SftpChannelFactory.ReceivedCalls().Count());
        Assert.Equal(4, _builder.HttpsSasChannelFactory.ReceivedCalls().Count());
    }

    [Fact]
    public async Task SftpTimeout_should_not_pass_over_sftp_on_later_cycles()
    {
        // Arrange
        ArrangeSasOnlyUpload();
        var systemUnderTest = _builder.Build();

        // Act
        for (var cycle = 0; cycle < 2; cycle++)
        {
            _builder.WithHttpResponse(HttpStatusCode.OK, ValidTokenJson);
            _builder.WithHttpResponse(HttpStatusCode.Created);
            await systemUnderTest.UploadFilesAsync(CancellationToken.None);
        }

        // Assert
        Assert.Equal(2, _builder.SftpChannelFactory.ReceivedCalls().Count());
    }

    [Fact]
    public async Task BlobUpload403_should_end_cycle_without_retrying_or_counting_a_rejection()
    {
        // Arrange
        _builder.FileManager
            .ListFilesInDirectory(Arg.Any<string>())
            .Returns(["file1.calr", "file2.calr"]);
        _builder.FileManager
            .LoadFromFileAsync(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(Array.Empty<byte>());
        _builder.SecureFtpClient
            .UploadFileAsync(Arg.Any<Stream>(), Arg.Any<string>(), Arg.Any<CancellationToken>())
            .ThrowsAsync(new SshOperationTimeoutException("simulated timeout"));
        _builder.WithHttpResponse(HttpStatusCode.OK, ValidTokenJson);
        _builder.WithHttpResponse(HttpStatusCode.Forbidden);
        var systemUnderTest = _builder.Build();

        // Act
        var result = await systemUnderTest.UploadFilesAsync(CancellationToken.None);

        // Assert
        Assert.Equal(0, result.FilesUploaded);
        var methods = _builder.HttpMessageHandler.CapturedRequests.Select(r => r.Method).ToList();
        Assert.Equal([HttpMethod.Post, HttpMethod.Put], methods);
        Assert.Equal(0, _builder.StateService.State.ConsecutiveUploadRejections);
        Assert.False(_builder.StateService.State.IsUploadBlocked);
    }

    [Fact]
    public async Task UploadsBlobToCorrectUrl()
    {
        _builder.FileManager.GetUploadFolder().Returns(_uploadFolderName);
        _builder.FileManager
            .ListFilesInDirectory(Arg.Any<string>())
            .Returns([$"{_uploadFolderName}/file1.calr"]);
        _builder.FileManager
            .LoadFromFileAsync(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(Array.Empty<byte>());
        _builder.SecureFtpClient
            .UploadFileAsync(Arg.Any<Stream>(), Arg.Any<string>(), Arg.Any<CancellationToken>())
            .ThrowsAsync(new SshOperationTimeoutException("simulated timeout"));
        _builder.WithHttpResponse(
            HttpStatusCode.OK,
            """{"sasUri":"https://testaccount.blob.core.windows.net/container?sv=test","expiresAt":"2030-01-01T00:00:00Z"}""");
        _builder.WithHttpResponse(HttpStatusCode.Created);

        var systemUnderTest = _builder.Build();

        await systemUnderTest.UploadFilesAsync(CancellationToken.None);

        var putRequest = _builder.HttpMessageHandler.CapturedRequests
            .FirstOrDefault(r => r.Method == HttpMethod.Put);
        Assert.NotNull(putRequest);
        Assert.Equal(
            "https://testaccount.blob.core.windows.net/container/file1.calr?sv=test",
            putRequest!.RequestUri?.ToString());
    }

    [Fact]
    public async Task UploadsBlobWithBlockBlobTypeHeader()
    {
        _builder.FileManager.GetUploadFolder().Returns(_uploadFolderName);
        _builder.FileManager
            .ListFilesInDirectory(Arg.Any<string>())
            .Returns(["file1.calr"]);
        _builder.FileManager
            .LoadFromFileAsync(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(Array.Empty<byte>());
        _builder.SecureFtpClient
            .UploadFileAsync(Arg.Any<Stream>(), Arg.Any<string>(), Arg.Any<CancellationToken>())
            .ThrowsAsync(new SshOperationTimeoutException("simulated timeout"));
        _builder.WithHttpResponse(
            HttpStatusCode.OK,
            """{"sasUri":"https://testaccount.blob.core.windows.net/container?sv=test","expiresAt":"2030-01-01T00:00:00Z"}""");
        _builder.WithHttpResponse(HttpStatusCode.Created);

        var systemUnderTest = _builder.Build();

        await systemUnderTest.UploadFilesAsync(CancellationToken.None);

        var putRequest = _builder.HttpMessageHandler.CapturedRequests
            .FirstOrDefault(r => r.Method == HttpMethod.Put);
        Assert.NotNull(putRequest);
        Assert.True(putRequest!.Headers.TryGetValues("x-ms-blob-type", out var values));
        Assert.Contains("BlockBlob", values);
    }

    [Fact]
    public async Task ReturnsEmptyResult_WhenNoFilesToUpload()
    {
        _builder.FileManager
            .ListFilesInDirectory(Arg.Any<string>())
            .Returns(Array.Empty<string>());
        var systemUnderTest = _builder.Build();

        var result = await systemUnderTest.UploadFilesAsync(CancellationToken.None);

        Assert.Equal(UploadResult.Empty, result);
        Assert.False(result.HasUploads);
    }

    [Fact]
    public async Task ReturnsUploadCount_WhenFilesUploaded()
    {
        _builder.FileManager
            .ListFilesInDirectory(Arg.Any<string>())
            .Returns(["file1.calr", "file2.calr"]);
        _builder.FileManager
            .LoadFromFileAsync(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(Array.Empty<byte>());
        _builder.RsaKeyProvider
            .GetPrivateKeyPem(Arg.Any<CancellationToken>())
            .Returns("test private key");
        var systemUnderTest = _builder
            .WithStorageAccounts(new Dictionary<string, string> { ["bucket1"] = "ftptestserver1" })
            .WithOptions(new RelayOptions { RegistrationToken = "bucket1.testUserName.token" })
            .WithHostFingerprint("test host fingerprint")
            .Build();

        var result = await systemUnderTest.UploadFilesAsync(CancellationToken.None);

        Assert.Equal(2, result.FilesUploaded);
        Assert.Equal(0, result.FilesFailed);
        Assert.True(result.HasUploads);
    }
}
