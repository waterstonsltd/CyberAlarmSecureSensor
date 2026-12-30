using CyberAlarm.SyslogRelay.Domain.Services;
using CyberAlarm.SyslogRelay.Domain.Upload.Services;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;

namespace CyberAlarm.SyslogRelay.Domain.Tests.Upload.Services;

public sealed class UploadRetentionServiceTests
{
    private const string UploadFolder = "upload";
    private const string FailedFolder = "failed";

    private readonly IFileManager _fileManager = Substitute.For<IFileManager>();
    private readonly FakeTimeProvider _timeProvider = new(new DateTimeOffset(2030, 1, 10, 0, 0, 0, TimeSpan.Zero));

    public UploadRetentionServiceTests()
    {
        _fileManager.GetUploadFolder().Returns(UploadFolder);
        _fileManager.GetFailedFolder().Returns(FailedFolder);
    }

    private UploadRetentionService Build(int days = 7) =>
        new(
            _fileManager,
            _timeProvider,
            Options.Create(new UploadRetentionOptions { UploadRetentionDays = days }),
            Substitute.For<ILogger<UploadRetentionService>>());

    [Fact]
    public void PruneExpiredFiles_should_delete_only_files_older_than_retention_in_upload_and_failed_folders()
    {
        // Arrange
        var now = _timeProvider.GetUtcNow();
        _fileManager.ListFilesInDirectory(UploadFolder).Returns(["old.calr", "new.calr"]);
        _fileManager.ListFilesInDirectory(FailedFolder).Returns(["old-failed.calr"]);
        _fileManager.GetLastWriteTimeUtc("old.calr").Returns(now.AddDays(-7).AddSeconds(-1));
        _fileManager.GetLastWriteTimeUtc("new.calr").Returns(now.AddDays(-6));
        _fileManager.GetLastWriteTimeUtc("old-failed.calr").Returns(now.AddDays(-30));

        // Act
        var deleted = Build().PruneExpiredFiles();

        // Assert
        Assert.Equal(2, deleted);
        _fileManager.Received(1).Delete("old.calr");
        _fileManager.Received(1).Delete("old-failed.calr");
        _fileManager.DidNotReceive().Delete("new.calr");
    }

    [Fact]
    public void PruneExpiredFiles_should_keep_going_when_a_file_cannot_be_deleted()
    {
        // Arrange
        var old = _timeProvider.GetUtcNow().AddDays(-10);
        _fileManager.ListFilesInDirectory(UploadFolder).Returns(["locked.calr", "old.calr"]);
        _fileManager.ListFilesInDirectory(FailedFolder).Returns([]);
        _fileManager.GetLastWriteTimeUtc(Arg.Any<string>()).Returns(old);
        _fileManager.When(f => f.Delete("locked.calr")).Do(_ => throw new IOException("in use"));

        // Act
        var deleted = Build().PruneExpiredFiles();

        // Assert
        Assert.Equal(1, deleted);
        _fileManager.Received(1).Delete("old.calr");
    }

    [Fact]
    public void PruneExpiredFiles_should_do_nothing_when_retention_is_disabled()
    {
        // Arrange
        // Act
        var deleted = Build(days: 0).PruneExpiredFiles();

        // Assert
        Assert.Equal(0, deleted);
        _fileManager.DidNotReceiveWithAnyArgs().Delete(default!);
    }
}
