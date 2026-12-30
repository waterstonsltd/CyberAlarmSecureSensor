using System.Net;
using System.Text.Json;
﻿using CyberAlarm.SyslogRelay.Domain.Extensions;
using CyberAlarm.SyslogRelay.Domain.State;
using CyberAlarm.SyslogRelay.Domain.Status;
using CyberAlarm.SyslogRelay.Domain.Tests;
using CyberAlarm.SyslogRelay.Domain.Tests.Builders;
using CyberAlarm.SyslogRelay.Tests.Common;
using Microsoft.Extensions.Logging;

namespace CyberAlarm.SyslogRelay.Domain.Tests.Initialisation;

public sealed class LoadStateActivityTests
{
    private readonly LoadStateActivityBuilder _builder = new();

    [Fact]
    public async Task RunAsync_should_load_state()
    {
        // Arrange
        var unitUnderTest = _builder.Build();

        // Act
        var result = await unitUnderTest.RunAsync(CancellationToken.None);

        // Assert
        Assert.True(result.IsSuccess);
        await _builder.StateService.Received(1).GetStateAsync(CancellationToken.None);
    }

    [Fact]
    public async Task RunAsync_should_succeed_and_clear_legacy_block_flag()
    {
        // Arrange
        _builder.StateService
            .GetStateAsync(Arg.Any<CancellationToken>())
            .Returns(new RelayStateBuilder().WithIsUploadBlocked(true).Build());
        RelayState? updated = null;
        _builder.StateService
            .UpdateStateAsync(Arg.Do<Func<RelayState, RelayState>>(updater => updated = updater(new RelayStateBuilder().WithIsUploadBlocked(true).Build())), Arg.Any<CancellationToken>())
            .Returns(new RelayStateBuilder().Build());

        var unitUnderTest = _builder.Build();

        // Act
        var result = await unitUnderTest.RunAsync(CancellationToken.None);

        // Assert
        Assert.True(result.IsSuccess);
        Assert.NotNull(updated);
        Assert.False(updated!.IsUploadBlocked);
        var logs = _builder.Logger.ReceivedLogs();
        Assert.Contains(logs, log => log.LogLevel == LogLevel.Warning && (log.Message ?? string.Empty).Contains("previously blocked"));
    }

    [Fact]
    public async Task RunAsync_should_succeed_without_writing_state_when_upload_is_suspended()
    {
        // Arrange
        _builder.StateService
            .GetStateAsync(Arg.Any<CancellationToken>())
            .Returns(new RelayStateBuilder().WithUploadSuspension(DateTimeOffset.UtcNow.AddHours(1)).Build() with
            {
                LastRunVersion = LoadStateActivityBuilder.BuildVersion,
            });

        var unitUnderTest = _builder.Build();

        // Act
        var result = await unitUnderTest.RunAsync(CancellationToken.None);

        // Assert
        Assert.True(result.IsSuccess);
        await _builder.StateService.DidNotReceiveWithAnyArgs().UpdateStateAsync(default!, default);
    }

    [Fact]
    public void RelayState_should_deserialise_legacy_json_with_default_suspension_values()
    {
        // Arrange
        const string legacyJson = """{"IsRegistered":true,"IsUploadBlocked":true,"StatusETag":"etag","RegistrationToken":"1.x.x"}""";

        // Act
        var state = JsonSerializer.Deserialize<RelayState>(legacyJson, SerializationOptions.Default);

        // Assert
        Assert.NotNull(state);
        Assert.True(state!.IsUploadBlocked);
        Assert.Equal(0, state.ConsecutiveUploadRejections);
        Assert.Null(state.UploadSuspendedAt);
        Assert.Null(state.UploadSuspendedUntil);
        Assert.Null(state.LastUploadRejectionReason);
        Assert.Null(state.LastRunVersion);
    }

    [Fact]
    public void RelayState_should_round_trip_suspension_values()
    {
        // Arrange
        var until = new DateTimeOffset(2030, 1, 1, 12, 0, 0, TimeSpan.Zero);
        var state = new RelayStateBuilder().WithUploadSuspension(until, "reason").Build() with
        {
            LastRunVersion = LoadStateActivityBuilder.BuildVersion,
        };

        // Act
        var json = JsonSerializer.Serialize(state, SerializationOptions.Default);
        var roundTripped = JsonSerializer.Deserialize<RelayState>(json, SerializationOptions.Default);

        // Assert
        Assert.Equal(state, roundTripped);
    }

    [Theory]
    [InlineData(null, LogLevel.Information, "now running")]
    [InlineData("1.0.199", LogLevel.Information, "upgraded")]
    [InlineData("1.0.201", LogLevel.Warning, "data loss or other issues")]
    [InlineData("1.0.1000", LogLevel.Warning, "data loss or other issues")]
    [InlineData("unrecognised", LogLevel.Information, "now running")]
    public async Task RunAsync_should_invalidate_status_on_first_run_upgrade_or_downgrade(
        string? previousVersion,
        LogLevel expectedLogLevel,
        string expectedMessage)
    {
        var state = new RelayStateBuilder().WithUploadSuspension(DateTimeOffset.UtcNow.AddHours(1)).Build() with
        {
            LastRunVersion = previousVersion,
        };
        var originalState = state;
        _builder.StateService.GetStateAsync(Arg.Any<CancellationToken>()).Returns(_ => state);
        _builder.StateService.UpdateStateAsync(Arg.Any<Func<RelayState, RelayState>>(), Arg.Any<CancellationToken>())
            .Returns(call => state = call.Arg<Func<RelayState, RelayState>>()(state));
        var activity = _builder.Build();

        var result = await activity.RunAsync(CancellationToken.None);

        Assert.True(result.IsSuccess);
        Assert.Equal(originalState with
        {
            LastRunVersion = LoadStateActivityBuilder.BuildVersion,
            StatusETag = string.Empty,
        }, state);
        Assert.Contains(_builder.Logger.ReceivedLogs(), log =>
            log.LogLevel == expectedLogLevel &&
            (log.Message ?? string.Empty).Contains(expectedMessage) &&
            (log.Message ?? string.Empty).Contains(previousVersion ?? "unknown") &&
            (log.Message ?? string.Empty).Contains(LoadStateActivityBuilder.BuildVersion));

        using var handler = new ETagHandler(_builder.StateService, Substitute.For<ILogger<ETagHandler>>())
        {
            InnerHandler = new TestHttpClientMessageHandler(() => new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)),
        };
        using var client = new HttpClient(handler);
        using var request = new HttpRequestMessage(HttpMethod.Get, "https://example.test/status");
        using var response = await client.SendAsync(request);
        Assert.Empty(request.Headers.IfNoneMatch);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Empty(state.StatusETag);

        _builder.StateService.ClearReceivedCalls();
        await activity.RunAsync(CancellationToken.None);
        await _builder.StateService.DidNotReceiveWithAnyArgs().UpdateStateAsync(default!, default);
        using var retry = new HttpRequestMessage(HttpMethod.Get, "https://example.test/status");
        using var retryResponse = await client.SendAsync(retry);
        Assert.Empty(retry.Headers.IfNoneMatch);
    }
}
