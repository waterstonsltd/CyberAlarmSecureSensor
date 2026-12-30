using CyberAlarm.EventBundler.Plugins.Compressors;
using CyberAlarm.EventBundler.Plugins.Encryptors;
using CyberAlarm.EventBundler.Plugins.Signers;
using CyberAlarm.EventBundler.Services;
using CyberAlarm.SyslogRelay.Common.EventBundler.Plugins;
using CyberAlarm.SyslogRelay.Common.Models;
using CyberAlarm.SyslogRelay.Domain.Diagnostics;
using CyberAlarm.SyslogRelay.Domain.Direction;
using CyberAlarm.SyslogRelay.Domain.HealthCheck;
using CyberAlarm.SyslogRelay.Domain.Ingestion;
using CyberAlarm.SyslogRelay.Domain.Initialisation;
using CyberAlarm.SyslogRelay.Domain.Parsing;
using CyberAlarm.SyslogRelay.Domain.Parsing.Barracuda;
using CyberAlarm.SyslogRelay.Domain.Parsing.Cisco;
using CyberAlarm.SyslogRelay.Domain.Parsing.Draytek;
using CyberAlarm.SyslogRelay.Domain.Parsing.LinuxNetfilter;
using CyberAlarm.SyslogRelay.Domain.Parsing.Meraki;
using CyberAlarm.SyslogRelay.Domain.Parsing.Mikrotik;
using CyberAlarm.SyslogRelay.Domain.Parsing.PaloAlto;
using CyberAlarm.SyslogRelay.Domain.Parsing.PfSense;
using CyberAlarm.SyslogRelay.Domain.Parsing.SonicWall;
using CyberAlarm.SyslogRelay.Domain.Parsing.Untangle;
using CyberAlarm.SyslogRelay.Domain.Parsing.WatchGuard;
using CyberAlarm.SyslogRelay.Domain.Parsing.Zyxel;
using CyberAlarm.SyslogRelay.Domain.PatternMatching;
using CyberAlarm.SyslogRelay.Domain.Pipeline;
using CyberAlarm.SyslogRelay.Domain.Pipeline.Stages;
using CyberAlarm.SyslogRelay.Domain.Registration;
using CyberAlarm.SyslogRelay.Domain.Services;
using CyberAlarm.SyslogRelay.Domain.State;
using CyberAlarm.SyslogRelay.Domain.Status;
using CyberAlarm.SyslogRelay.Domain.Upload.Infrastructure;
using CyberAlarm.SyslogRelay.Domain.Upload.Scheduling;
using CyberAlarm.SyslogRelay.Domain.Upload.Services;
using CyberAlarm.SyslogRelay.Domain.Upload.Services.Channels;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Polly;
using Polly.Extensions.Http;

namespace CyberAlarm.SyslogRelay.Domain;

public static class ServiceCollectionExtensions
{
    public static IServiceCollection AddDomainServices(this IServiceCollection services, IConfiguration configuration)
    {
        services.AddHealthCheckFor([
            nameof(InitialisationService),
            nameof(PatternMatchingStage),
            nameof(ParsingStage),
            nameof(ValidationStage),
            nameof(BufferedPersistenceStage),
            nameof(FileWatcher),
            nameof(TcpListener),
            nameof(TlsListener),
            nameof(UdpListener),
        ]);

        services.AddTransient<IPeriodicOperation, PeriodicOperation>();
        services.AddTransient<IPlatformService, PlatformService>();
        services.AddSingleton<PipelineMetrics>();
        services.AddSingleton<UploadMetrics>();
        services.AddTransient<PipelineStageServices>();
        services.AddSingleton<WanLearner>();
        services.AddSingleton<ILearnedWanStore, FileLearnedWanStore>();

        services.AddScoped<ETagHandler>();
        services.AddScoped<InitialisationService>()
            .AddTransient<IStartupActivity, CheckWriteAccessActivity>()
            .AddTransient<IStartupActivity, InitialiseHealthCheckActivity>()
            .AddTransient<IStartupActivity, CheckConfigurationActivity>()
            .AddTransient<IStartupActivity, LoadStateActivity>()
            .AddTransient<IStartupActivity, FetchStatusActivity>()
            .AddTransient<IStartupActivity, RegistrationActivity>()
            .AddTransient<IStartupActivity, DeleteTemporaryFiles>()
            .AddTransient<IStartupActivity, InitialiseUploadMetricsActivity>();

        services.AddScoped<IRegistrationClient, RegistrationClient>();
        services.AddScoped<IRegistrationService, RegistrationService>();

        services.AddSingleton<IFileSelector, FileSelector>();
        services.AddSingleton<ISourceGrouper, SourceGrouper>();
        services.AddSingleton<IFileBundler, FileBundler>();
        services.AddSingleton<ISecureUploader, SecureUploader>();
        services.AddSingleton<IJitterSource, RandomJitterSource>();
        services.AddSingleton<IUploadSuspensionPolicy, UploadSuspensionPolicy>();
        services.AddSingleton<IUploadRetentionService, UploadRetentionService>();
        services.AddSingleton<UploadPipelineServices>();
        services.AddSingleton<ISecureFtpClientFactory, SecureFtpClientFactory>();
        if (!configuration.GetValue<bool>(nameof(RelayOptions.ForceHttpsUpload)))
        {
            services.AddSingleton<IUploadChannelFactory, SftpUploadChannelFactory>();
        }

        services.AddSingleton<IUploadChannelFactory, HttpsSasUploadChannelFactory>();
        services.AddHttpClient(nameof(SecureUploader));

        services.AddSingleton<IFileManager, FileManager>();
        services.AddSingleton<IRsaKeyProvider, RsaKeyProvider>();
        services.AddSingleton<IStateService, StateService>()
            .Decorate<IStateService, CachedStateService>();
        services.AddSingleton<IStatusClient, StatusClient>();
        services.AddSingleton<IStatusService, StatusService>()
            .Decorate<IStatusService, CachedStatusService>();
        services.AddSingleton(TimeProvider.System);

        if (configuration.GetValue<bool>(nameof(RelayOptions.FileWatcherReplayRawExports)))
        {
            services.AddSingleton<IFileIngestionReader, RawExportIngestionReader>();
        }
        else
        {
            services.AddSingleton<IFileIngestionReader, FileIngestionReader>();
        }

        services.AddSingleton<FileWatcher>();
        services.AddSingleton<TcpListener>();
        services.AddSingleton<TlsListener>();
        services.AddSingleton<UdpListener>();
        services.AddSingleton<IPatternMatchingService, PatternMatchingService>();
        services.AddSingleton<IParserFactory, ParserFactory>()
            .AddParser<CefParser>()
            .AddParser<CiscoAsaParser>()
            .AddParser<CiscoFirepowerAsaStyleParser>()
            .AddParser<BarracudaCgfKvpParser>()
            .AddParser<BarracudaCgfParser>()
            .AddParser<BarracudaCgfThreatParser>()
            .AddParser<DraytekParser>()
            .AddParser<MerakiParser>()
            .AddParser<PaloAltoParser>()
            .AddParser<PfSenseParser>()
            .AddParser<MikrotikParser>()
            .AddParser<LinuxNetfilterParser>()
            .AddParser<JsonParser>()
            .AddParser<KeyValueParser>()
            .AddParser<WatchGuardDimensionParser>()
            .AddParser<WatchGuardFireboxParser>()
            .AddParser<SonicWallParser>()
            .AddParser<UntangleParser>()
            .AddParser<ZyxelParser>()
            .AddParser<NullParser>();
        services.AddSingleton(provider =>
            PipelineBuilder
                .StartWith(provider => provider.GetRequiredService<PatternMatchingStage>())
                .Then(provider => provider.GetRequiredService<ParsingStage>())
                .Then(provider => provider.GetRequiredService<ValidationStage>())
                .Then(provider => provider.GetRequiredService<BufferedPersistenceStage>())
                .Build(provider))
            .AddTransient<PatternMatchingStage>()
            .AddTransient<ParsingStage>()
            .AddTransient<ValidationStage>()
            .AddTransient<BufferedPersistenceStage>();

        services.Configure<PipelineOptions>(configuration);
        services.Configure<RelayOptions>(configuration);

        services.AddTransient<DiagnosticsService>();
        services.AddTransient<SupportBundleService>();

        services.AddHttpClient(nameof(RegistrationClient))
            .AddPolicyHandler(HttpPolicyExtensions
            .HandleTransientHttpError()
            .WaitAndRetryAsync(5, retry => TimeSpan.FromSeconds(retry)));
        services.AddHttpClient(nameof(StatusClient))
            .AddHttpMessageHandler<ETagHandler>();
        services.AddMemoryCache();

        return services;
    }

    public static IServiceCollection AddEventBundlerServices(this IServiceCollection services)
    {
        services.AddTransient<ISigner, RsaPssSha256Signer>();
        services.AddTransient(sp => sp.GetServices<ISigner>().ToArray());
        services.AddTransient<ICompressor, BrotliCompressor>();
        services.AddTransient(sp => sp.GetServices<ICompressor>().ToArray());
        services.AddTransient<IAsymmetricEncryptor, RsaOaepSha256AsymmetricEncryptor>();
        services.AddTransient(sp => sp.GetServices<IAsymmetricEncryptor>().ToArray());
        services.AddTransient<ISymmetricEncryptor, Aes256GcmSymmetricEncryptor>();
        services.AddTransient(sp => sp.GetServices<ISymmetricEncryptor>().ToArray());
        services.AddTransient<IEventBundlerService, EventBundlerService>();
        services.AddTransient<IEventPackerService, EventPackerService>();
        services.AddTransient<IPluginFactory<ISigner>, PluginFactory<ISigner>>();
        services.AddTransient<IPluginFactory<ICompressor>, PluginFactory<ICompressor>>();
        services.AddTransient<IPluginFactory<IAsymmetricEncryptor>, PluginFactory<IAsymmetricEncryptor>>();
        services.AddTransient<IPluginFactory<ISymmetricEncryptor>, PluginFactory<ISymmetricEncryptor>>();

        return services;
    }

    public static IServiceCollection AddScheduledServices(this IServiceCollection services, IConfiguration configuration)
    {
        services.AddTransient<IScheduler, Scheduler>();
        services.AddTransient<Func<TimeSpan, IPeriodicTimer>>(_ =>
        {
            return timeSpan => new StandardPeriodicTimer(timeSpan);
        });

        services.Configure<ScheduleOptions>(configuration);
        services.Configure<UploadSuspensionOptions>(configuration);
        services.Configure<UploadRetentionOptions>(configuration);

        return services;
    }

    public static IServiceCollection AddHealthCheckFor(this IServiceCollection services, string[] servicesToRegister)
    {
        services.AddSingleton<IHealthCheckService, HealthCheckService>();
        services.PostConfigure<HealthCheckOptions>(options => options.ServicesToRegister = servicesToRegister);

        return services;
    }

    public static IServiceCollection AddParser<TParser>(this IServiceCollection services)
        where TParser : class, IParser
    {
        services.AddKeyedTransient<IParser, TParser>(typeof(TParser).Name);
        return services;
    }
}
