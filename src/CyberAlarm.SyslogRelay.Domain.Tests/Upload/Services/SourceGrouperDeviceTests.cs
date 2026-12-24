using System.Text.Json;
using CyberAlarm.SyslogRelay.Common.EventBundler.Models;
using CyberAlarm.SyslogRelay.Common.Models;
using CyberAlarm.SyslogRelay.Domain.Tests.Builders;
using CyberAlarm.SyslogRelay.Domain.Upload.Services;
using CyberAlarm.SyslogRelay.Tests.Common;
using Microsoft.Extensions.Logging;

namespace CyberAlarm.SyslogRelay.Domain.Tests.Upload.Services;

/// <summary>Grouping by firewall below the source address (plan decision 15).</summary>
public sealed class SourceGrouperDeviceTests
{
    private const string Output = "output";
    private const string Address = "192.0.2.1";
    private readonly SourceGrouperBuilder _builder = new();
    private readonly List<string> _movedTo = [];
    private readonly List<(string Path, BundleEvent[] Events)> _written = [];
    private Dictionary<string, EventsMetaData> _metaData = [];

    public SourceGrouperDeviceTests()
    {
        _builder.FileManager.GetSourceGroupFolder().Returns(Output);
        _builder.FileManager.ListFilesInDirectory(Arg.Any<string>()).Returns(["file1.log"]);
        _builder.FileManager
            .When(fm => fm.Move(Arg.Any<string>(), Arg.Any<string>()))
            .Do(call => _movedTo.Add(call.ArgAt<string>(1)));
        _builder.FileManager
            .When(fm => fm.AppendAndSaveItemsAsNdjson(Arg.Any<IEnumerable<BundleEvent>>(), Arg.Any<string>(), Arg.Any<CancellationToken>()))
            .Do(call => _written.Add((call.ArgAt<string>(1), call.Arg<IEnumerable<BundleEvent>>().ToArray())));
        _builder.FileManager
            .When(fm => fm.SerialiseToFileAsync(Arg.Any<Dictionary<string, EventsMetaData>>(), Arg.Any<string>(), Arg.Any<CancellationToken>()))
            .Do(call => _metaData = call.Arg<Dictionary<string, EventsMetaData>>());
    }

    [Fact]
    public async Task One_device_at_an_address_gets_a_device_folder_and_its_identity_in_the_metadata()
    {
        var grouper = Build(Event(Address).WithDevice("FGTEXAMPLE0001", DeviceIdSource.DeviceField, "example-fw"));

        await grouper.GroupLogsBySourceAsync(CancellationToken.None);

        var hash = SourceGrouper.DeviceHash("FGTEXAMPLE0001");
        var path = Assert.Single(_movedTo);
        Assert.Equal(Path.Combine(Output, "udp", Address, hash), Path.GetDirectoryName(path));
        var meta = Assert.Single(_metaData.Values);
        Assert.Equal(("FGTEXAMPLE0001", "DeviceField", "example-fw"), (meta.DeviceId, meta.DeviceIdSource, meta.DeviceName));
    }

    [Fact]
    public async Task A_nameless_first_line_does_not_hide_the_name_of_a_later_line_of_the_same_device()
    {
        var grouper = Build(
            Event(Address).WithDevice("EXAMPLESERIAL01"),
            Event(Address).WithDevice("EXAMPLESERIAL01", DeviceIdSource.DeviceField, "example-pa"));

        await grouper.GroupLogsBySourceAsync(CancellationToken.None);

        var meta = Assert.Single(_metaData.Values);
        Assert.Equal(("EXAMPLESERIAL01", "example-pa"), (meta.DeviceId, meta.DeviceName));
    }

    [Fact]
    public async Task Several_devices_behind_one_address_are_uploaded_separately()
    {
        var grouper = Build(
            Event(Address).WithDevice("FGTEXAMPLE0001"),
            Event(Address).WithDevice("FGTEXAMPLE0002"),
            Event(Address).WithDevice("FGTEXAMPLE0001"),
            Event(Address).WithDevice("example-host", DeviceIdSource.SyslogHeader));

        await grouper.GroupLogsBySourceAsync(CancellationToken.None);

        Assert.Equal(3, _movedTo.Count);
        Assert.Equal(
            new Dictionary<string, int> { ["FGTEXAMPLE0001"] = 2, ["FGTEXAMPLE0002"] = 1, ["example-host"] = 1 },
            _metaData.Values.ToDictionary(m => m.DeviceId!, m => m.TotalEvents));
        Assert.All(_metaData.Values, m => Assert.Equal(Address, m.Source));
    }

    [Fact]
    public async Task Two_draytek_routers_behind_one_address_are_two_device_groups()
    {
        var grouper = Build(
            DraytekEvent("<134>Feb 11 15:03:45 RTR-ONE_abcd: 1449bc220888:[FILTER][Pass]"),
            DraytekEvent("<134>Feb 11 15:03:46 RTR-TWO_efgh: [FILTER][Pass]"),
            DraytekEvent("<134>Feb 11 15:03:47 RTR-ONE_abcd: 1449bc220888:[FILTER][Pass]"));

        await grouper.GroupLogsBySourceAsync(CancellationToken.None);

        Assert.Equal(2, _movedTo.Count);
        Assert.Equal(["RTR-ONE_abcd", "RTR-TWO_efgh"], _metaData.Values.Select(m => m.DeviceId!).Order());
    }

    [Fact]
    public async Task Two_sophos_utm_firewalls_behind_one_address_are_two_device_groups()
    {
        var grouper = Build(
            SophosEvent("<6>2026:12:17-10:00:00 fw-one ulogd[1]: x"),
            SophosEvent("<6>2026:12:17-10:00:01 fw-two ulogd[1]: x"),
            SophosEvent("<6>2026:12:17-10:00:02 FW-ONE ulogd[1]: x"));

        await grouper.GroupLogsBySourceAsync(CancellationToken.None);

        Assert.Equal(2, _movedTo.Count);
        Assert.Equal(["fw-one", "fw-two"], _metaData.Values.Select(m => m.DeviceId!).Order());
    }

    private static ParsedEventBuilder DraytekEvent(string log)
    {
        var device = new CyberAlarm.SyslogRelay.Domain.Parsing.Draytek.DraytekParser().FindDevice(log);
        return Event(Address).WithDevice(device!.DeviceId, device.Source, device.DeviceName);
    }

    private static ParsedEventBuilder SophosEvent(string log)
    {
        var device = CyberAlarm.SyslogRelay.Domain.DeviceIdentification.SophosUtmHeader.FindDevice(log);
        return Event(Address).WithDevice(device!.DeviceId, device.Source);
    }

    [Fact]
    public async Task An_HA_pair_on_two_addresses_shows_as_two_devices()
    {
        var grouper = Build(
            Event("192.0.2.1").WithDevice("FGTEXAMPLE0001"),
            Event("192.0.2.2").WithDevice("FGTEXAMPLE0002"));

        await grouper.GroupLogsBySourceAsync(CancellationToken.None);

        Assert.Equal(
            [("192.0.2.1", "FGTEXAMPLE0001"), ("192.0.2.2", "FGTEXAMPLE0002")],
            _metaData.Values.Select(m => (m.Source, m.DeviceId!)).Order());
    }

    [Fact]
    public async Task Sender_address_fallback_uploads_exactly_as_today()
    {
        var timestamp = new DateTime(2026, 12, 17, 0, 0, 0, DateTimeKind.Utc);
        var parseResult = new ParseResult("203.0.113.5", "192.0.2.10", 51000, 443, EventProtocol.Tcp, EventAction.Allow, IsSourceLocal: false, IsDestinationLocal: true);
        var withFallback = new ParsedEvent(timestamp, new(IngestionMethod.Udp, Address), null, "p", parseResult, ValidationStatus.Success, Address, DeviceIdSource.SenderAddress);
        var withoutDevice = withFallback with { DeviceId = null, DeviceIdSource = null };

        var today = await GroupAsync(withoutDevice);
        var fallback = await GroupAsync(withFallback);

        Assert.Equal(today, fallback);
        Assert.Equal(Path.Combine(Output, "udp", Address), today.Folder);
        Assert.Equal(
            """{"IngestionMethod":"udp","Source":"192.0.2.1","TotalEvents":1,"UnmatchedEvents":0,"UnparsedEvents":0,"LocalOnlyEvents":0,"OutboundEvents":0,"IgnoredEvents":0}""",
            today.MetaData);
    }

    [Fact]
    public async Task Devices_over_the_cap_stay_at_address_level_with_one_warning()
    {
        var events = Enumerable.Range(0, SourceGrouper.MaxDeviceGroupsPerSource + 5)
            .Select(i => Event(Address).WithDevice($"EXAMPLE{i:D4}"))
            .ToArray();
        var grouper = Build(events);

        await grouper.GroupLogsBySourceAsync(CancellationToken.None);

        Assert.Equal(SourceGrouper.MaxDeviceGroupsPerSource, _metaData.Values.Count(m => m.DeviceId is not null));
        var addressLevel = Assert.Single(_metaData.Values, m => m.DeviceId is null);
        Assert.Equal(5, addressLevel.TotalEvents);
        Assert.Single(_builder.Logger.ReceivedLogs(), log => log.LogLevel == LogLevel.Warning);
    }

    [Theory]
    [InlineData("../../etc/passwd")]
    [InlineData("C:\\Windows\\example")]
    [InlineData("a name with spaces and * ? : |")]
    public void Device_folder_is_twelve_lowercase_hex_characters_whatever_the_id(string deviceId)
    {
        var hash = SourceGrouper.DeviceHash(deviceId);

        Assert.Matches("^[0-9a-f]{12}$", hash);
        Assert.Equal(hash, SourceGrouper.DeviceHash(deviceId));
        Assert.NotEqual(hash, SourceGrouper.DeviceHash(deviceId + "x"));
    }

    [Fact]
    public async Task Reply_packets_are_counted_and_not_uploaded_and_inbound_events_are_counted()
    {
        var inbound = new ParseResult("203.0.113.5", "192.0.2.10", 443, 51000, EventProtocol.Tcp, EventAction.Allow, Direction: EventDirection.Inbound, DirectionSource: DirectionSource.AddressTest);
        var grouper = Build(
            Event(Address).WithParseResult(inbound).WithValidationStatus(ValidationStatus.ReplyPacket),
            Event(Address).WithParseResult(inbound).WithValidationStatus(ValidationStatus.Success));

        await grouper.GroupLogsBySourceAsync(CancellationToken.None);

        var meta = Assert.Single(_metaData.Values);
        Assert.Equal((2, 2, 1), (meta.TotalEvents, meta.InboundEvents, meta.ReplyPacketEvents));
        Assert.Single(_written.SelectMany(w => w.Events));
    }

    [Fact]
    public async Task A_renamed_firewall_alone_at_its_address_carries_a_rename_hint()
    {
        var grouper = _builder.Build();

        await RunAsync(grouper, Event(Address).WithDevice("old-name", DeviceIdSource.SyslogHeader));
        Assert.Null(Assert.Single(_metaData.Values).ReplacesDeviceId);

        await RunAsync(grouper, Event(Address).WithDevice("new-name", DeviceIdSource.SyslogHeader));
        Assert.Equal("old-name", _metaData.Values.Single(m => m.DeviceId == "new-name").ReplacesDeviceId);
    }

    [Fact]
    public async Task No_rename_hint_when_several_firewalls_share_the_address()
    {
        var grouper = _builder.Build();

        await RunAsync(grouper, Event(Address).WithDevice("FGTEXAMPLE0001"), Event(Address).WithDevice("FGTEXAMPLE0002"));
        await RunAsync(grouper, Event(Address).WithDevice("FGTEXAMPLE0003"));

        Assert.All(_metaData.Values, m => Assert.Null(m.ReplacesDeviceId));
    }

    [Fact]
    public async Task Metadata_holds_only_the_latest_runs_files()
    {
        var grouper = _builder.Build();

        await RunAsync(grouper, Event("192.0.2.1"));
        await RunAsync(grouper, Event("192.0.2.2"));

        var meta = Assert.Single(_metaData.Values);
        Assert.Equal("192.0.2.2", meta.Source);
    }

    [Fact]
    public async Task The_product_of_the_matched_lines_is_sent_in_the_metadata()
    {
        var grouper = Build(
            Event(Address).WithDevice("FGTEXAMPLE0001").WithProduct("Example Firewall"),
            Event(Address).WithDevice("FGTEXAMPLE0001").WithProduct("Example Firewall").WithValidationStatus(ValidationStatus.OutboundEvent),
            Event(Address).WithDevice("FGTEXAMPLE0001").WithValidationStatus(ValidationStatus.UnableToPatternMatch));

        await grouper.GroupLogsBySourceAsync(CancellationToken.None);

        Assert.Equal("Example Firewall", Assert.Single(_metaData.Values).Product);
    }

    [Fact]
    public async Task Each_device_behind_one_address_gets_its_own_product()
    {
        var grouper = Build(
            Event(Address).WithDevice("FGTEXAMPLE0001").WithProduct("Example Firewall"),
            Event(Address).WithDevice("example-host", DeviceIdSource.SyslogHeader).WithProduct("Other Firewall"));

        await grouper.GroupLogsBySourceAsync(CancellationToken.None);

        Assert.Equal(
            new Dictionary<string, string?> { ["FGTEXAMPLE0001"] = "Example Firewall", ["example-host"] = "Other Firewall" },
            _metaData.Values.ToDictionary(m => m.DeviceId!, m => m.Product));
    }

    [Theory]
    [InlineData(9, "Example Firewall")]
    [InlineData(8, null)]
    public async Task A_product_is_sent_only_when_it_has_the_minimum_share_of_matched_lines(int linesOfTen, string? expected)
    {
        Assert.Equal(90, SourceGrouper.MinimumProductSharePercent);
        var events = Enumerable.Range(0, 10)
            .Select(i => Event(Address)
                .WithDevice("example-host", DeviceIdSource.SyslogHeader)
                .WithProduct(i < linesOfTen ? "Example Firewall" : "Other Firewall"))
            .ToArray();
        var grouper = Build(events);

        await grouper.GroupLogsBySourceAsync(CancellationToken.None);

        Assert.Equal(expected, Assert.Single(_metaData.Values).Product);
    }

    [Fact]
    public async Task No_product_is_sent_when_no_line_names_one()
    {
        var grouper = Build(Event(Address).WithDevice("FGTEXAMPLE0001"), Event(Address).WithDevice("FGTEXAMPLE0001"));

        await grouper.GroupLogsBySourceAsync(CancellationToken.None);

        Assert.Null(Assert.Single(_metaData.Values).Product);
    }

    private static ParsedEventBuilder Event(string address) =>
        new ParsedEventBuilder().WithIngestionMethod(IngestionMethod.Udp).WithSource(address);

    private SourceGrouper Build(params ParsedEventBuilder[] events)
    {
        _builder.FileManager
            .DeserialiseFromNdjson<ParsedEvent>(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(events.Select(e => e.Build()).ToArray());
        return _builder.Build();
    }

    private async Task RunAsync(SourceGrouper grouper, params ParsedEventBuilder[] events)
    {
        _builder.FileManager
            .DeserialiseFromNdjson<ParsedEvent>(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(events.Select(e => e.Build()).ToArray());
        await grouper.GroupLogsBySourceAsync(CancellationToken.None);
    }

    private async Task<(string? Folder, string MetaData, string Lines)> GroupAsync(ParsedEvent parsedEvent)
    {
        _movedTo.Clear();
        _written.Clear();
        _builder.FileManager
            .DeserialiseFromNdjson<ParsedEvent>(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns([parsedEvent]);

        await _builder.Build().GroupLogsBySourceAsync(CancellationToken.None);

        return (
            Path.GetDirectoryName(Assert.Single(_movedTo)),
            JsonSerializer.Serialize(Assert.Single(_metaData.Values), SerializationOptions.Default),
            string.Join('\n', _written.SelectMany(w => w.Events).Select(e => JsonSerializer.Serialize(e, SerializationOptions.Ndjson))));
    }
}
