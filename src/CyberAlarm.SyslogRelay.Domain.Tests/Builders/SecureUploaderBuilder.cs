using System.Net;
using System.Security.Cryptography;
using System.Text;
using CyberAlarm.SyslogRelay.Common.Status.Models;
using CyberAlarm.SyslogRelay.Domain.Services;
using CyberAlarm.SyslogRelay.Domain.State;
using CyberAlarm.SyslogRelay.Domain.Status;
using CyberAlarm.SyslogRelay.Domain.Upload.Infrastructure;
using CyberAlarm.SyslogRelay.Domain.Upload.Services;
using CyberAlarm.SyslogRelay.Domain.Upload.Services.Channels;
using CyberAlarm.SyslogRelay.Tests.Common;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;

namespace CyberAlarm.SyslogRelay.Domain.Tests.Builders;

internal sealed class SecureUploaderBuilder
{
    private static readonly Lazy<string> _testPrivateKeyPem = new(() =>
    {
        using var rsa = RSA.Create(1024);
        return rsa.ExportRSAPrivateKeyPem();
    });

    private string _hostFingerprint = "default test host fingerprint";
    private string? _secondaryHostFingerprint;
    private Dictionary<string, string> _storageAccounts = new()
    {
        { "testBucket", "teststorageaccount" }
    };

    public SecureUploaderBuilder()
    {
        FileManager = Substitute.For<IFileManager>();
        FileManager
            .GetUploadFolder()
            .Returns("folder");
        RsaKeyProvider = Substitute.For<IRsaKeyProvider>();
        RsaKeyProvider
            .GetPrivateKeyPem(Arg.Any<CancellationToken>())
            .Returns(_testPrivateKeyPem.Value);
        StateService = new InMemoryStateService();
        TimeProvider = new FakeTimeProvider(new DateTimeOffset(2030, 1, 1, 0, 0, 0, TimeSpan.Zero));
        JitterSource = Substitute.For<IJitterSource>();
        JitterSource.NextDouble().Returns(0.5);
        SuspensionLogger = Substitute.For<ILogger<UploadSuspensionPolicy>>();
        SecureFtpClient = Substitute.For<ISecureFtpClient>();
        SecureFtpClient.IsConnected.Returns(call => IsClientConnected);
        SecureFtpClient
            .When(client => client.Connect())
            .Do(_ => IsClientConnected = true);
        SecureFtpClient
            .When(client => client.Disconnect())
            .Do(_ => IsClientConnected = false);
        Logger = Substitute.For<ILogger<SecureUploader>>();
        UploadMetrics = new UploadMetrics(new TestMeterFactory());
        SftpChannelFactory = Substitute.For<IUploadChannelFactory>();
        SftpChannelFactory
            .Create(Arg.Any<UploadContext>())
            .Returns(_ => new SftpUploadChannel(SecureFtpClient, FileManager, UploadMetrics, Logger));
        RelayOptions = new RelayOptions
        {
            RegistrationToken = "testBucket.testUserName.testToken",
            ApiBaseUrl = "https://test-api.example.com"
        };
        StatusService = Substitute.For<IStatusService>();
        StatusService
            .GetStatusAsync(Arg.Any<CancellationToken>())
            .Returns(_ => new RelayStatus
            {
                StorageAccounts = _storageAccounts,
                CurrentVersion = string.Empty,
                HostFingerprint = _hostFingerprint,
                SecondaryHostFingerprint = _secondaryHostFingerprint,
                MinimumSupportedVersion = string.Empty,
                ServerPublicKey = string.Empty,
            });
        HttpMessageHandler = new CapturingHttpMessageHandler();
        var fakeHttpClientFactory = Substitute.For<IHttpClientFactory>();
        fakeHttpClientFactory
            .CreateClient(Arg.Any<string>())
            .Returns(new HttpClient(HttpMessageHandler));
        HttpsSasChannelFactory = Substitute.For<IUploadChannelFactory>();
        HttpsSasChannelFactory
            .Create(Arg.Any<UploadContext>())
            .Returns(callInfo => new HttpsSasUploadChannel(
                fakeHttpClientFactory,
                callInfo.ArgAt<UploadContext>(0),
                FileManager,
                UploadMetrics,
                Logger));
    }

    public SecureUploaderBuilder WithSecureFtpClient(ISecureFtpClient secureFtpClient)
    {
        SftpChannelFactory
            .Create(Arg.Any<UploadContext>())
            .Returns(_ => new SftpUploadChannel(secureFtpClient, FileManager, UploadMetrics, Logger));
        return this;
    }

    public SecureUploaderBuilder WithState(RelayState state)
    {
        StateService.SetStateAsync(state, CancellationToken.None).GetAwaiter().GetResult();
        return this;
    }

    public SecureUploaderBuilder WithSuspensionOptions(UploadSuspensionOptions options)
    {
        SuspensionOptions = options;
        return this;
    }

    public SecureUploaderBuilder WithOptions(RelayOptions relayOptions)
    {
        RelayOptions = relayOptions;
        return this;
    }

    public SecureUploaderBuilder WithStorageAccounts(Dictionary<string, string> storageAccounts)
    {
        _storageAccounts = storageAccounts;
        return this;
    }

    public SecureUploaderBuilder WithHostFingerprint(string hostFingerprint)
    {
        _hostFingerprint = hostFingerprint;
        return this;
    }

    public SecureUploaderBuilder WithSecondaryHostFingerprint(string secondaryHostFingerprint)
    {
        _secondaryHostFingerprint = secondaryHostFingerprint;
        return this;
    }

    public SecureUploaderBuilder WithHttpResponse(HttpStatusCode statusCode, string? jsonContent = null)
    {
        HttpMessageHandler.Enqueue(new HttpResponseMessage(statusCode)
        {
            Content = jsonContent is null
                ? null
                : new StringContent(jsonContent, Encoding.UTF8, "application/json")
        });
        return this;
    }

    public bool IsClientConnected { get; set; }

    public IFileManager FileManager { get; }

    public IRsaKeyProvider RsaKeyProvider { get; }

    public InMemoryStateService StateService { get; }

    public FakeTimeProvider TimeProvider { get; }

    public IJitterSource JitterSource { get; }

    public ILogger<UploadSuspensionPolicy> SuspensionLogger { get; }

    public UploadSuspensionOptions SuspensionOptions { get; private set; } = new();

    public IStatusService StatusService { get; }

    public ISecureFtpClient SecureFtpClient { get; }

    public IUploadChannelFactory SftpChannelFactory { get; }

    public IUploadChannelFactory HttpsSasChannelFactory { get; }

    public CapturingHttpMessageHandler HttpMessageHandler { get; }

    public UploadMetrics UploadMetrics { get; }

    public RelayOptions RelayOptions { get; private set; }

    public ILogger<SecureUploader> Logger { get; }

    public SecureUploader Build() => new(
        FileManager,
        RsaKeyProvider,
        StatusService,
        [SftpChannelFactory, HttpsSasChannelFactory],
        Options.Create(RelayOptions),
        new UploadSuspensionPolicy(
            StateService,
            TimeProvider,
            JitterSource,
            Options.Create(SuspensionOptions),
            SuspensionLogger),
        Substitute.For<IUploadRetentionService>(),
        TimeProvider,
        UploadMetrics,
        Logger);
}

internal sealed class CapturingHttpMessageHandler : HttpMessageHandler
{
    private readonly Queue<HttpResponseMessage> _queue = new();

    public List<HttpRequestMessage> CapturedRequests { get; } = [];

    public void Enqueue(HttpResponseMessage response) => _queue.Enqueue(response);

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        CapturedRequests.Add(request);
        return Task.FromResult(
            _queue.TryDequeue(out var response)
                ? response
                : new HttpResponseMessage(HttpStatusCode.OK));
    }
}
