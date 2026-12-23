using CyberAlarm.SyslogRelay.Common.Models;
using CyberAlarm.SyslogRelay.Domain.HealthCheck;
using CyberAlarm.SyslogRelay.Domain.Pipeline;
using CyberAlarm.SyslogRelay.Domain.Pipeline.Stages;
using CyberAlarm.SyslogRelay.Domain.Services;
using CyberAlarm.SyslogRelay.Tests.Common;
using FluentResults;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;

namespace CyberAlarm.SyslogRelay.Domain.Tests.Pipeline;

public sealed class ParsingStageTests
{
    [Fact]
    public async Task Should_log_parse_failure_summary_without_raw_event_data()
    {
        // Arrange
        const string rawData = "secret-payload";
        var input = new PatternMatchingStageOutput(
            SyslogEvent.FromFile("root", rawData),
            new PatternMatchResult("Fortigate", new FailingParser()));

        var logger = CreateLogger();
        var outputs = new List<ParsingStageOutput>();
        var unitUnderTest = CreateStage(outputs, logger);

        // Act
        await unitUnderTest.StartAsync(CancellationToken.None);
        await unitUnderTest.EnqueueAsync(input, CancellationToken.None);
        await unitUnderTest.StopAsync(CancellationToken.None);

        // Assert
        Assert.Single(outputs);

        var message = Assert.Single(logger.ReceivedLogs()
            .Where(log => log.Message?.Contains("Failed to parse", StringComparison.Ordinal) == true)
            .Select(log => log.Message));

        Assert.Equal("Failed to parse 1 event(s) with pattern 'Fortigate' and parser 'FailingParser'.", message);
        Assert.DoesNotContain(rawData, message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Should_rate_limit_parse_failure_logs_within_interval()
    {
        // Arrange — time is frozen so all rapid failures fall within the 1-minute window.
        var timeProvider = new FakeTimeProvider();
        var logger = CreateLogger();
        var outputs = new List<ParsingStageOutput>();
        var unitUnderTest = CreateStage(outputs, logger, timeProvider);

        // Act
        await unitUnderTest.StartAsync(CancellationToken.None);

        for (var count = 0; count < 100; count++)
        {
            await unitUnderTest.EnqueueAsync(
                new PatternMatchingStageOutput(
                    SyslogEvent.FromFile("root", $"raw-{count}"),
                    new PatternMatchResult("Fortigate", new FailingParser())),
                CancellationToken.None);
        }

        await unitUnderTest.StopAsync(CancellationToken.None);

        // Assert — only the first failure should be logged; the rest are within the interval.
        var parseFailureLogs = logger.ReceivedLogs()
            .Where(log => log.Message?.Contains("Failed to parse", StringComparison.Ordinal) == true)
            .Select(log => log.Message)
            .ToList();

        Assert.Single(parseFailureLogs);
        Assert.Contains("Failed to parse 1 event(s) with pattern 'Fortigate' and parser 'FailingParser'.", parseFailureLogs);
    }

    [Fact]
    public async Task Should_log_parse_failure_again_after_interval_elapses()
    {
        // Arrange
        var timeProvider = new FakeTimeProvider();
        var logger = CreateLogger();
        var outputs = new List<ParsingStageOutput>();
        var signal = new SignallingStage<ParsingStageOutput>(outputs);
        var unitUnderTest = CreateStageWithNextStage(signal, logger, timeProvider);

        var failingInput = new PatternMatchingStageOutput(
            SyslogEvent.FromFile("root", "raw"),
            new PatternMatchResult("Fortigate", new FailingParser()));

        // Act — enqueue first, wait for it to be processed, then advance time, then enqueue second.
        await unitUnderTest.StartAsync(CancellationToken.None);

        var waitForFirst = signal.WaitForNextAsync();
        await unitUnderTest.EnqueueAsync(failingInput, CancellationToken.None);
        await waitForFirst;

        timeProvider.Advance(TimeSpan.FromHours(2));

        await unitUnderTest.EnqueueAsync(failingInput, CancellationToken.None);
        await unitUnderTest.StopAsync(CancellationToken.None);

        // Assert — both failures should be logged because time elapsed between them.
        var parseFailureLogs = logger.ReceivedLogs()
            .Where(log => log.Message?.Contains("Failed to parse", StringComparison.Ordinal) == true)
            .Select(log => log.Message)
            .ToList();

        Assert.Equal(2, parseFailureLogs.Count);
        Assert.Contains("Failed to parse 1 event(s) with pattern 'Fortigate' and parser 'FailingParser'.", parseFailureLogs);
        Assert.Contains("Failed to parse 2 event(s) with pattern 'Fortigate' and parser 'FailingParser'.", parseFailureLogs);
    }

    [Fact]
    public async Task Should_rate_limit_no_pattern_match_logs_within_interval()
    {
        // Arrange — time is frozen so all rapid misses fall within the 1-minute window.
        var timeProvider = new FakeTimeProvider();
        var logger = CreateLogger();
        var outputs = new List<ParsingStageOutput>();
        var unitUnderTest = CreateStage(outputs, logger, timeProvider);

        // Act
        await unitUnderTest.StartAsync(CancellationToken.None);

        for (var count = 0; count < 100; count++)
        {
            await unitUnderTest.EnqueueAsync(
                new PatternMatchingStageOutput(SyslogEvent.FromFile("root", $"raw-{count}"), null),
                CancellationToken.None);
        }

        await unitUnderTest.StopAsync(CancellationToken.None);

        // Assert — only the first miss should be logged.
        var noPatternMatchLogs = logger.ReceivedLogs()
            .Where(log => log.Message?.Contains("Skipped parsing", StringComparison.Ordinal) == true)
            .Select(log => log.Message)
            .ToList();

        Assert.Single(noPatternMatchLogs);
        Assert.Contains("Skipped parsing for 1 event(s) with no matching pattern.", noPatternMatchLogs);
    }

    [Fact]
    public async Task Should_log_no_pattern_match_again_after_interval_elapses()
    {
        // Arrange
        var timeProvider = new FakeTimeProvider();
        var logger = CreateLogger();
        var outputs = new List<ParsingStageOutput>();
        var signal = new SignallingStage<ParsingStageOutput>(outputs);
        var unitUnderTest = CreateStageWithNextStage(signal, logger, timeProvider);

        var noMatchInput = new PatternMatchingStageOutput(SyslogEvent.FromFile("root", "raw"), null);

        // Act — wait for first to be processed before advancing time.
        await unitUnderTest.StartAsync(CancellationToken.None);

        var waitForFirst = signal.WaitForNextAsync();
        await unitUnderTest.EnqueueAsync(noMatchInput, CancellationToken.None);
        await waitForFirst;

        timeProvider.Advance(TimeSpan.FromHours(2));

        await unitUnderTest.EnqueueAsync(noMatchInput, CancellationToken.None);
        await unitUnderTest.StopAsync(CancellationToken.None);

        // Assert
        var noPatternMatchLogs = logger.ReceivedLogs()
            .Where(log => log.Message?.Contains("Skipped parsing", StringComparison.Ordinal) == true)
            .Select(log => log.Message)
            .ToList();

        Assert.Equal(2, noPatternMatchLogs.Count);
        Assert.Contains("Skipped parsing for 1 event(s) with no matching pattern.", noPatternMatchLogs);
        Assert.Contains("Skipped parsing for 2 event(s) with no matching pattern.", noPatternMatchLogs);
    }

    [Fact]
    public async Task Should_set_is_ignored_when_log_contains_ignored_substring()
    {
        // Arrange
        var parser = Substitute.For<IParser>();
        var input = new PatternMatchingStageOutput(
            SyslogEvent.FromFile("root", "type=\"siem\" extra=data"),
            new PatternMatchResult("Fortigate", parser, ["type=\"siem\""]));  

        var outputs = new List<ParsingStageOutput>();
        var unitUnderTest = CreateStage(outputs, CreateLogger());

        // Act
        await unitUnderTest.StartAsync(CancellationToken.None);
        await unitUnderTest.EnqueueAsync(input, CancellationToken.None);
        await unitUnderTest.StopAsync(CancellationToken.None);

        // Assert
        var result = Assert.Single(outputs);
        Assert.True(result.IsIgnored);
        parser.DidNotReceive().Parse(Arg.Any<string>());
    }

    [Fact]
    public async Task Should_not_set_is_ignored_when_log_does_not_contain_ignored_substring()
    {
        // Arrange
        var parser = Substitute.For<IParser>();
        parser.Parse(Arg.Any<string>()).Returns(Result.Fail<ParseResult>("fail"));
        var input = new PatternMatchingStageOutput(
            SyslogEvent.FromFile("root", "type=\"traffic\" extra=data"),
            new PatternMatchResult("Fortigate", parser, ["type=\"siem\""]));  

        var outputs = new List<ParsingStageOutput>();
        var unitUnderTest = CreateStage(outputs, CreateLogger());

        // Act
        await unitUnderTest.StartAsync(CancellationToken.None);
        await unitUnderTest.EnqueueAsync(input, CancellationToken.None);
        await unitUnderTest.StopAsync(CancellationToken.None);

        // Assert
        var result = Assert.Single(outputs);
        Assert.False(result.IsIgnored);
        parser.Received().Parse("type=\"traffic\" extra=data");
    }

    [Fact]
    public async Task Should_resolve_the_header_host_for_parsed_ignored_unparsed_and_unmatched_lines()
    {
        // Arrange
        const string raw = "<134>Dec 17 10:00:00 example-fw kernel: x";
        var parsing = Substitute.For<IParser>();
        parsing.Parse(Arg.Any<string>()).Returns(new ParseResult("203.0.113.5", "192.0.2.10", 1, 2, EventProtocol.Tcp, EventAction.Allow));
        var failing = Substitute.For<IParser>();
        failing.Parse(Arg.Any<string>()).Returns(Result.Fail<ParseResult>("fail"));

        var outputs = new List<ParsingStageOutput>();
        var unitUnderTest = CreateStage(outputs, CreateLogger());

        // Act
        await unitUnderTest.StartAsync(CancellationToken.None);
        await unitUnderTest.EnqueueAsync(new(Udp(raw), new PatternMatchResult("p", parsing)), CancellationToken.None);
        await unitUnderTest.EnqueueAsync(new(Udp(raw), new PatternMatchResult("p", failing)), CancellationToken.None);
        await unitUnderTest.EnqueueAsync(new(Udp(raw), new PatternMatchResult("p", parsing, ["kernel"])), CancellationToken.None);
        await unitUnderTest.EnqueueAsync(new(Udp(raw), null), CancellationToken.None);
        await unitUnderTest.StopAsync(CancellationToken.None);

        // Assert
        Assert.Equal(4, outputs.Count);
        Assert.All(outputs, o => Assert.Equal(new DeviceIdentity("example-fw", DeviceIdSource.SyslogHeader), o.Device));
    }

    [Fact]
    public async Task Should_keep_a_different_header_host_apart_and_a_headerless_line_at_the_sender_address()
    {
        // Arrange
        var outputs = new List<ParsingStageOutput>();
        var unitUnderTest = CreateStage(outputs, CreateLogger());

        // Act
        await unitUnderTest.StartAsync(CancellationToken.None);
        await unitUnderTest.EnqueueAsync(new(Udp("<134>Dec 17 10:00:00 example-ap kernel: x"), null), CancellationToken.None);
        await unitUnderTest.EnqueueAsync(new(Udp("kernel: no header here"), null), CancellationToken.None);
        await unitUnderTest.StopAsync(CancellationToken.None);

        // Assert
        Assert.Equal(new DeviceIdentity("example-ap", DeviceIdSource.SyslogHeader), outputs[0].Device);
        Assert.Equal(new DeviceIdentity("198.51.100.1", DeviceIdSource.SenderAddress), outputs[1].Device);
    }

    private static SyslogEvent Udp(string raw) =>
        SyslogEvent.FromUdp(new(System.Net.IPAddress.Parse("198.51.100.1"), 514), System.Text.Encoding.UTF8.GetBytes(raw));

    private static ParsingStage CreateStage(
        List<ParsingStageOutput> outputs,
        ILogger<ParsingStage> logger,
        TimeProvider? timeProvider = null)
    {
        return CreateStageWithNextStage(new TestStage<ParsingStageOutput>(outputs), logger, timeProvider);
    }

    private static ParsingStage CreateStageWithNextStage(
        IPipelineStage<ParsingStageOutput> nextStage,
        ILogger<ParsingStage> logger,
        TimeProvider? timeProvider = null)
    {
        var applicationManager = Substitute.For<IApplicationManager>();
        var healthCheckService = Substitute.For<IHealthCheckService>();
        var healthToken = Substitute.For<IHealthToken>();

        healthToken.HealthyAsync(Arg.Any<CancellationToken>()).Returns(Task.CompletedTask);
        healthToken.UnhealthyAsync(Arg.Any<CancellationToken>()).Returns(Task.CompletedTask);
        healthToken.UnregisterAsync(Arg.Any<CancellationToken>()).Returns(Task.CompletedTask);
        healthCheckService.GetHealthToken(Arg.Any<string>()).Returns(healthToken);

        return new ParsingStage(
            new PipelineStageServices(applicationManager, healthCheckService, Options.Create(new PipelineOptions
            {
                ParsingDegreeOfParallelism = 1,
            }), new PipelineMetrics(new TestMeterFactory())),
            logger,
            timeProvider)
        {
            NextStage = nextStage,
        };
    }

    private static ILogger<ParsingStage> CreateLogger()
    {
        var logger = Substitute.For<ILogger<ParsingStage>>();
        logger.IsEnabled(Arg.Any<LogLevel>()).Returns(true);
        return logger;
    }

    private sealed class FailingParser : IParser
    {
        public Result Initialise(object? config) => Result.Ok();

        public Result<ParseResult> Parse(string log) => Result.Fail<ParseResult>("Failed");
    }

    /// <summary>
    /// A downstream stage that signals a <see cref="Task"/> each time it receives
    /// a message, enabling tests to wait for a specific item to be processed before
    /// advancing a <see cref="FakeTimeProvider"/>.
    /// </summary>
    private sealed class SignallingStage<TInput>(List<TInput> results) : IPipelineStage<TInput>
    {
        private TaskCompletionSource _tcs = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public IPipelineStage? NextStage => null;

        public Task WaitForNextAsync()
        {
            _tcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            return _tcs.Task;
        }

        public Task EnqueueAsync(TInput input, CancellationToken cancellationToken)
        {
            results.Add(input);
            _tcs.TrySetResult();
            return Task.CompletedTask;
        }

        public Task StartAsync(CancellationToken cancellationToken) => Task.CompletedTask;

        public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    }
}