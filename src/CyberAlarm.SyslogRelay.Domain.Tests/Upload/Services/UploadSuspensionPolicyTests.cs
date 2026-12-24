using CyberAlarm.SyslogRelay.Domain.Tests.Builders;
using CyberAlarm.SyslogRelay.Domain.Upload.Services;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;

namespace CyberAlarm.SyslogRelay.Domain.Tests.Upload.Services;

public sealed class UploadSuspensionPolicyTests
{
    private readonly InMemoryStateService _stateService = new();
    private readonly FakeTimeProvider _timeProvider = new(new DateTimeOffset(2030, 1, 1, 0, 0, 0, TimeSpan.Zero));
    private readonly IJitterSource _jitter = Substitute.For<IJitterSource>();

    private UploadSuspensionPolicy Build() =>
        new(
            _stateService,
            _timeProvider,
            _jitter,
            Options.Create(new UploadSuspensionOptions()),
            Substitute.For<ILogger<UploadSuspensionPolicy>>());

    [Theory]
    [InlineData(0.0, 54)]
    [InlineData(0.5, 60)]
    [InlineData(0.999999, 66)]
    public async Task RecordRejectionAsync_should_apply_plus_or_minus_ten_percent_jitter(double random, int expectedMinutes)
    {
        // Arrange
        _jitter.NextDouble().Returns(random);
        var unitUnderTest = Build();

        // Act
        for (var i = 0; i < 3; i++)
        {
            await unitUnderTest.RecordRejectionAsync("403", CancellationToken.None);
        }

        // Assert
        var actual = _stateService.State.UploadSuspendedUntil!.Value - _timeProvider.GetUtcNow();
        Assert.Equal(expectedMinutes, actual.TotalMinutes, 0);
    }

    [Fact]
    public async Task RecordRejectionAsync_should_never_exceed_cap_even_with_maximum_jitter_and_many_rejections()
    {
        // Arrange
        _jitter.NextDouble().Returns(0.999999);
        var unitUnderTest = Build();

        // Act
        for (var i = 0; i < 500; i++)
        {
            await unitUnderTest.RecordRejectionAsync("403", CancellationToken.None);
        }

        // Assert
        var actual = _stateService.State.UploadSuspendedUntil!.Value - _timeProvider.GetUtcNow();
        Assert.True(actual <= TimeSpan.FromHours(24));
    }

    [Theory]
    [InlineData(0.0, 1296)]
    [InlineData(0.5, 1440)]
    [InlineData(0.999999, 1440)]
    public async Task RecordRejectionAsync_should_still_apply_jitter_once_the_cap_is_reached(double random, int expectedMinutes)
    {
        // Arrange
        _jitter.NextDouble().Returns(random);
        var unitUnderTest = Build();

        // Act
        for (var i = 0; i < 20; i++)
        {
            await unitUnderTest.RecordRejectionAsync("403", CancellationToken.None);
        }

        // Assert
        var actual = _stateService.State.UploadSuspendedUntil!.Value - _timeProvider.GetUtcNow();
        Assert.Equal(expectedMinutes, actual.TotalMinutes, 0);
    }

    [Fact]
    public async Task GetActiveSuspensionAsync_should_bring_a_suspension_beyond_the_cap_back_within_it()
    {
        // Arrange
        var now = _timeProvider.GetUtcNow();
        await _stateService.SetStateAsync(
            new RelayStateBuilder().WithUploadSuspension(now.AddDays(400)).Build(),
            CancellationToken.None);
        var unitUnderTest = Build();

        // Act
        var suspension = await unitUnderTest.GetActiveSuspensionAsync(CancellationToken.None);

        // Assert
        Assert.NotNull(suspension);
        Assert.Equal(now + TimeSpan.FromHours(24), suspension!.Until);
        Assert.Equal(now + TimeSpan.FromHours(24), _stateService.State.UploadSuspendedUntil);
        Assert.Equal(3, _stateService.State.ConsecutiveUploadRejections);
    }

    [Fact]
    public async Task GetActiveSuspensionAsync_should_leave_a_suspension_within_the_cap_unchanged()
    {
        // Arrange
        var until = _timeProvider.GetUtcNow().AddHours(24);
        await _stateService.SetStateAsync(
            new RelayStateBuilder().WithUploadSuspension(until).Build(),
            CancellationToken.None);
        var unitUnderTest = Build();

        // Act
        var suspension = await unitUnderTest.GetActiveSuspensionAsync(CancellationToken.None);

        // Assert
        Assert.NotNull(suspension);
        Assert.Equal(until, suspension!.Until);
        Assert.Equal(until, _stateService.State.UploadSuspendedUntil);
    }

    [Fact]
    public async Task RecordRejectionAsync_should_preserve_first_suspension_time_when_extending_suspension()
    {
        // Arrange
        _jitter.NextDouble().Returns(0.5);
        var unitUnderTest = Build();
        for (var i = 0; i < 3; i++)
        {
            await unitUnderTest.RecordRejectionAsync("403", CancellationToken.None);
        }

        var firstSuspendedAt = _timeProvider.GetUtcNow();
        _timeProvider.Advance(TimeSpan.FromHours(1));

        // Act
        await unitUnderTest.RecordRejectionAsync("403", CancellationToken.None);

        // Assert
        Assert.Equal(firstSuspendedAt, _stateService.State.UploadSuspendedAt);
        Assert.Equal(_timeProvider.GetUtcNow() + TimeSpan.FromHours(2), _stateService.State.UploadSuspendedUntil);
    }

    [Fact]
    public async Task RecordRejectionAsync_should_start_new_suspension_period_after_success()
    {
        // Arrange
        _jitter.NextDouble().Returns(0.5);
        var unitUnderTest = Build();
        for (var i = 0; i < 3; i++)
        {
            await unitUnderTest.RecordRejectionAsync("403", CancellationToken.None);
        }

        await unitUnderTest.RecordSuccessAsync(CancellationToken.None);
        _timeProvider.Advance(TimeSpan.FromHours(2));

        // Act
        for (var i = 0; i < 3; i++)
        {
            await unitUnderTest.RecordRejectionAsync("403", CancellationToken.None);
        }

        // Assert
        Assert.Equal(_timeProvider.GetUtcNow(), _stateService.State.UploadSuspendedAt);
        Assert.Equal(_timeProvider.GetUtcNow() + TimeSpan.FromHours(1), _stateService.State.UploadSuspendedUntil);
    }

    [Fact]
    public async Task RecordRejectionAsync_should_not_suspend_before_threshold()
    {
        // Arrange
        var unitUnderTest = Build();

        // Act
        await unitUnderTest.RecordRejectionAsync("403", CancellationToken.None);
        await unitUnderTest.RecordRejectionAsync("403", CancellationToken.None);

        // Assert
        Assert.Null(await unitUnderTest.GetActiveSuspensionAsync(CancellationToken.None));
        Assert.Equal(2, _stateService.State.ConsecutiveUploadRejections);
    }
}
