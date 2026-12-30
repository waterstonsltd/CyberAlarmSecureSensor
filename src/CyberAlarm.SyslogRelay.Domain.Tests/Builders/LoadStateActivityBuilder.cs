using CyberAlarm.SyslogRelay.Domain.Initialisation;
using CyberAlarm.SyslogRelay.Domain.State;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace CyberAlarm.SyslogRelay.Domain.Tests.Builders;

internal sealed class LoadStateActivityBuilder
{
    public const string BuildVersion = "1.0.200";

    public LoadStateActivityBuilder()
    {
        StateService = Substitute.For<IStateService>();
        StateService
            .GetStateAsync(Arg.Any<CancellationToken>())
            .Returns(new RelayStateBuilder().Build() with { LastRunVersion = BuildVersion });

        Logger = Substitute.For<ILogger<LoadStateActivity>>();
    }

    public IStateService StateService { get; }

    public ILogger<LoadStateActivity> Logger { get; }

    public LoadStateActivity Build() =>
        new(StateService, Options.Create(new RelayOptionsBuilder().WithBuildVersion(BuildVersion).Build()), Logger);
}
