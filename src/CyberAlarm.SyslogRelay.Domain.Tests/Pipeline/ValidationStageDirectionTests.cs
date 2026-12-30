using System.Text.Json;
using CyberAlarm.SyslogRelay.Common.Models;
using CyberAlarm.SyslogRelay.Domain.Direction;
using CyberAlarm.SyslogRelay.Domain.Parsing;
using CyberAlarm.SyslogRelay.Domain.Parsing.Cisco;
using CyberAlarm.SyslogRelay.Domain.Parsing.SonicWall;
using CyberAlarm.SyslogRelay.Domain.Pipeline;
using CyberAlarm.SyslogRelay.Domain.Tests.Builders;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;

namespace CyberAlarm.SyslogRelay.Domain.Tests.Pipeline;

/// <summary>Story 04: ValidationStage classifies direction, filters replies and holds back internal firewalls' inbound events.</summary>
public sealed class ValidationStageDirectionTests
{
    private const string Source = "root";
    private const string DeviceId = "FGTEXAMPLE0001";
    private static readonly FirewallKey Firewall = new(Source, DeviceId);
    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 12, 17, 0, 0, 0, TimeSpan.Zero));

    [Theory]
    [InlineData(98, 51000, 443, ValidationStatus.Success)]
    [InlineData(537, 51000, 443, ValidationStatus.Success)]
    [InlineData(98, 443, 51000, ValidationStatus.ReplyPacket)]
    [InlineData(537, 443, 51000, ValidationStatus.ReplyPacket)]
    public async Task Sonicwall_action_fallback_preserves_validation_and_all_other_fields(
        int messageId, int sourcePort, int destinationPort, ValidationStatus expectedStatus)
    {
        var parser = new SonicWallParser();
        Assert.True(parser.Initialise(new SonicWallParserConfig { AllowActionValues = ["allow"] }).IsSuccess);
        var parsed = parser.Parse($@"id=firewall sn=AABBCCDD1234 fw=192.0.2.1 m={messageId} src=203.0.113.10:{sourcePort}:X1 dst=192.0.2.10:{destinationPort}:X2 proto=tcp fw_action=""NA""");
        Assert.True(parsed.IsSuccess);
        Assert.Equal(EventAction.Allow, parsed.Value.Action);
        var options = new PipelineOptions { AdditionalLocalSubnet = "192.0.2.0/24" };
        var before = parsed.Value with { Action = EventAction.Unknown };

        var previous = await ValidateAsync(before, options);
        var current = await ValidateAsync(parsed.Value, options);

        Assert.Equal(expectedStatus, previous.ValidationResult.ValidationStatus);
        Assert.Equal(previous.ValidationResult, current.ValidationResult);
        Assert.Equal(previous.ParseResult! with { Action = EventAction.Allow }, current.ParseResult);
    }

    [Fact]
    public async Task Upload_json_is_identical_to_before_apart_from_the_two_direction_fields()
    {
        var parseResult = new ParseResult("203.0.113.5", "192.168.1.10", 51000, 22, EventProtocol.Tcp, EventAction.Deny);
        const string Before =
            """{"SourceIp":"203.0.113.5","DestinationIp":"192.168.1.10","SourcePort":51000,"DestinationPort":22,"Protocol":"Tcp","Action":"Deny","IsSourceLocal":false,"IsDestinationLocal":true}""";

        var result = await ValidateAsync(parseResult);

        Assert.Equal(ValidationStatus.Success, result.ValidationResult.ValidationStatus);
        Assert.Equal(
            Before[..^1] + ""","Direction":"Inbound","DirectionSource":"AddressTest"}""",
            JsonSerializer.Serialize(result.ParseResult, SerializationOptions.Ndjson));
    }

    [Fact]
    public async Task Public_to_public_with_nothing_learned_uploads_exactly_as_before()
    {
        var parseResult = new ParseResult("203.0.113.5", "198.51.100.10", 51000, 22, EventProtocol.Tcp, EventAction.Deny);

        var result = await ValidateAsync(parseResult);

        Assert.Equal(ValidationStatus.Success, result.ValidationResult.ValidationStatus);
        Assert.Equal(
            """{"SourceIp":"203.0.113.5","DestinationIp":"198.51.100.10","SourcePort":51000,"DestinationPort":22,"Protocol":"Tcp","Action":"Deny","IsSourceLocal":false,"IsDestinationLocal":false}""",
            JsonSerializer.Serialize(result.ParseResult, SerializationOptions.Ndjson));
    }

    [Theory]
    [InlineData(true, ValidationStatus.OutboundEvent, EventDirection.Outbound, DirectionSource.Stated)]
    [InlineData(false, ValidationStatus.Success, EventDirection.Inbound, DirectionSource.AddressTest)]
    public async Task Removing_direction_rules_from_a_pattern_returns_its_lines_to_the_address_test(
        bool withRule, ValidationStatus expectedStatus, EventDirection expectedDirection, DirectionSource expectedSource)
    {
        var rule = withRule ? """, "directionRules": [{ "key": "srcintf", "values": ["root"], "direction": "Outbound" }]""" : string.Empty;
        var parser = new KeyValueParser();
        Assert.True(parser.Initialise(JsonSerializer.Deserialize<object>(
            """{ "useRegex": true, "sourceIpKeys": ["srcip"], "destinationIpKeys": ["dstip"], "sourcePortKeys": ["srcport"], "destinationPortKeys": ["dstport"], "protocolKeys": ["proto"], "actionKeys": ["action"], "allowActionValues": ["accept"] """ + rule + "}")).IsSuccess);
        var parseResult = parser.Parse("""type="traffic" srcintf="root" srcip=203.0.113.5 dstip=192.168.1.10 srcport=5000 dstport=22 proto=6 action="accept" """).Value;

        var result = await ValidateAsync(parseResult);

        Assert.Equal(expectedStatus, result.ValidationResult.ValidationStatus);
        Assert.Equal((expectedDirection, expectedSource), (result.ParseResult!.Direction!.Value, result.ParseResult.DirectionSource!.Value));
    }

    [Theory]
    [InlineData("100.64.0.1", "100.127.255.254")]
    [InlineData("100.100.1.1", "192.168.1.10")]
    public async Task Shared_address_space_is_local(string source, string destination)
    {
        var result = await ValidateAsync(new ParseResult(source, destination, 51000, 22, EventProtocol.Tcp, EventAction.Allow));

        Assert.Equal(ValidationStatus.LocalOnlyEvent, result.ValidationResult.ValidationStatus);
        Assert.True(result.ParseResult!.IsSourceLocal);
    }

    [Fact]
    public async Task Additional_local_subnet_accepts_several_ranges()
    {
        var options = new PipelineOptions { AdditionalLocalSubnet = "198.51.100.0/24, 203.0.113.0/24" };

        var result = await ValidateAsync(new ParseResult("198.51.100.5", "203.0.113.5", 51000, 22, EventProtocol.Tcp, EventAction.Allow), options);

        Assert.Equal(ValidationStatus.LocalOnlyEvent, result.ValidationResult.ValidationStatus);
    }

    [Fact]
    public async Task A_stated_inbound_between_local_addresses_is_local()
    {
        var parseResult = new ParseResult("10.0.0.5", "192.168.1.10", 51000, 22, EventProtocol.Tcp, EventAction.Allow, Direction: EventDirection.Inbound, DirectionSource: DirectionSource.Stated);

        var result = await ValidateAsync(parseResult);

        Assert.Equal(ValidationStatus.LocalOnlyEvent, result.ValidationResult.ValidationStatus);
        Assert.Equal(DirectionSource.LocalNetwork, result.ParseResult!.DirectionSource);
    }

    [Theory]
    [InlineData(false, ValidationStatus.OutboundEvent)]
    [InlineData(true, ValidationStatus.Success)]
    public async Task Firepower_built_inbound_from_local_to_public_obeys_outbound_upload_setting(
        bool uploadOutboundData, ValidationStatus expectedStatus)
    {
        var parser = new CiscoFirepowerAsaStyleParser();
        var parsed = parser.Parse("%FTD-6-302013: Built inbound TCP connection 1 for client:10.0.0.5/50000 (10.0.0.5/50000) to uplink:203.0.113.5/443 (203.0.113.5/443)");
        Assert.True(parsed.IsSuccess);
        Assert.Equal(DirectionSource.Stated, parsed.Value.DirectionSource);
        Assert.Equal(EventDirection.Inbound, parsed.Value.Direction);

        var result = await ValidateAsync(parsed.Value, new PipelineOptions { UploadOutboundData = uploadOutboundData });

        Assert.Equal(expectedStatus, result.ValidationResult.ValidationStatus);
        Assert.Equal(EventDirection.Outbound, result.ParseResult!.Direction);
        Assert.Equal(DirectionSource.AddressTest, result.ParseResult.DirectionSource);
        Assert.Equal("10.0.0.5", result.ParseResult.SourceIp);
        Assert.Equal("203.0.113.5", result.ParseResult.DestinationIp);
        Assert.Equal(50000, result.ParseResult.SourcePort);
        Assert.Equal(443, result.ParseResult.DestinationPort);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Firepower_built_inbound_from_public_to_local_is_uploaded_not_a_reply(bool uploadOutboundData)
    {
        var parser = new CiscoFirepowerAsaStyleParser();
        var parsed = parser.Parse("%FTD-6-302013: Built inbound TCP connection 1 for uplink:203.0.113.5/443 (203.0.113.5/443) to server:10.0.0.5/50000 (10.0.0.5/50000)");
        Assert.True(parsed.IsSuccess);

        var result = await ValidateAsync(parsed.Value, new PipelineOptions { UploadOutboundData = uploadOutboundData });

        Assert.Equal(ValidationStatus.Success, result.ValidationResult.ValidationStatus);
        Assert.Equal(EventDirection.Inbound, result.ParseResult!.Direction);
        Assert.Equal(DirectionSource.Stated, result.ParseResult.DirectionSource);
        Assert.Equal("203.0.113.5", result.ParseResult.SourceIp);
        Assert.Equal("10.0.0.5", result.ParseResult.DestinationIp);
    }

    [Theory]
    [InlineData("100.64.0.5", "203.0.113.5", "")]
    [InlineData("fc00::5", "2001:db8::5", "")]
    [InlineData("fe80::5", "2001:db8::5", "")]
    [InlineData("198.51.100.5", "203.0.113.5", "198.51.100.0/24")]
    public async Task Stated_inbound_from_shared_ipv6_or_configured_local_ranges_to_public_is_outbound(
        string source, string destination, string additionalLocalSubnet)
    {
        var parsed = new ParseResult(source, destination, 50000, 443, EventProtocol.Tcp, EventAction.Allow,
            Direction: EventDirection.Inbound, DirectionSource: DirectionSource.Stated);

        var result = await ValidateAsync(parsed, new PipelineOptions { AdditionalLocalSubnet = additionalLocalSubnet });

        Assert.True(result.ParseResult!.IsSourceLocal);
        Assert.False(result.ParseResult.IsDestinationLocal);
        Assert.Equal(EventDirection.Outbound, result.ParseResult.Direction);
        Assert.Equal(DirectionSource.AddressTest, result.ParseResult.DirectionSource);
        Assert.Equal(ValidationStatus.OutboundEvent, result.ValidationResult.ValidationStatus);
    }

    [Fact]
    public async Task An_inbound_reply_is_a_reply_packet_and_keeps_its_direction()
    {
        var result = await ValidateAsync(new ParseResult("203.0.113.5", "192.168.1.10", 443, 51000, EventProtocol.Tcp, EventAction.Allow));

        Assert.Equal(ValidationStatus.ReplyPacket, result.ValidationResult.ValidationStatus);
        Assert.Equal((EventDirection.Inbound, DirectionSource.AddressTest), (result.ParseResult!.Direction!.Value, result.ParseResult.DirectionSource!.Value));
    }

    [Fact]
    public async Task An_inbound_packet_to_a_learned_wan_from_a_well_known_port_is_a_reply_packet()
    {
        var learner = Learner();
        learner.Observe(Firewall, new ParseResult("10.0.0.5", "203.0.113.5", 51000, 443, EventProtocol.Tcp, EventAction.Allow, TranslatedSourceIp: "198.51.100.7"));

        var result = await ValidateAsync(new ParseResult("203.0.113.5", "198.51.100.7", 443, 41184, EventProtocol.Tcp, EventAction.Allow), learner: learner);

        Assert.Equal(ValidationStatus.ReplyPacket, result.ValidationResult.ValidationStatus);
        Assert.Equal((EventDirection.Inbound, DirectionSource.LearnedWan), (result.ParseResult!.Direction!.Value, result.ParseResult.DirectionSource!.Value));
    }

    [Fact]
    public async Task A_stated_inbound_session_from_a_well_known_port_is_not_a_reply()
    {
        var parseResult = new ParseResult("203.0.113.5", "198.51.100.10", 443, 51000, EventProtocol.Tcp, EventAction.Allow, Direction: EventDirection.Inbound, DirectionSource: DirectionSource.Stated);

        var result = await ValidateAsync(parseResult);

        Assert.Equal(ValidationStatus.Success, result.ValidationResult.ValidationStatus);
    }

    [Fact]
    public async Task An_inbound_event_from_a_firewall_with_only_private_translated_sources_is_uploaded()
    {
        var learner = Learner();
        var nat = new ParseResult("10.0.0.5", "203.0.113.5", 51000, 443, EventProtocol.Tcp, EventAction.Allow, TranslatedSourceIp: "100.64.0.9");
        learner.Observe(Firewall, nat);
        _time.Advance(TimeSpan.FromHours(25));
        learner.Observe(Firewall, nat);

        var result = await ValidateAsync(new ParseResult("203.0.113.5", "192.168.1.10", 51000, 22, EventProtocol.Tcp, EventAction.Deny), learner: learner);

        Assert.Equal(ValidationStatus.Success, result.ValidationResult.ValidationStatus);
    }

    [Fact]
    public async Task An_inbound_event_to_a_configured_wan_is_uploaded()
    {
        var learner = Learner(additionalWans: "198.51.100.0/29");
        var nat = new ParseResult("10.0.0.5", "203.0.113.5", 51000, 443, EventProtocol.Tcp, EventAction.Allow, TranslatedSourceIp: "100.64.0.9");
        learner.Observe(Firewall, nat);
        _time.Advance(TimeSpan.FromHours(25));
        learner.Observe(Firewall, nat);

        var result = await ValidateAsync(new ParseResult("203.0.113.5", "198.51.100.6", 51000, 22, EventProtocol.Tcp, EventAction.Deny), learner: learner);

        Assert.Equal(FirewallRole.InternetFacing, learner.GetRole(Firewall));
        Assert.Equal(ValidationStatus.Success, result.ValidationResult.ValidationStatus);
        Assert.Equal((EventDirection.Inbound, DirectionSource.LearnedWan), (result.ParseResult!.Direction!.Value, result.ParseResult.DirectionSource!.Value));
    }

    [Fact]
    public async Task A_firewall_with_unknown_role_uploads_its_inbound_events()
    {
        var result = await ValidateAsync(new ParseResult("203.0.113.5", "192.168.1.10", 51000, 22, EventProtocol.Tcp, EventAction.Deny), learner: Learner());

        Assert.Equal(ValidationStatus.Success, result.ValidationResult.ValidationStatus);
    }

    [Fact]
    public async Task Learned_wans_are_saved_on_stop_and_loaded_on_start()
    {
        var store = new MemoryStore();
        var first = Learner();
        first.Observe(Firewall, new ParseResult("10.0.0.5", "203.0.113.5", 51000, 443, EventProtocol.Tcp, EventAction.Allow, TranslatedSourceIp: "198.51.100.7"));
        await RunAsync(first, store, []);

        var second = Learner();
        await RunAsync(second, store, []);

        Assert.NotNull(store.Saved);
        Assert.True(second.IsWanAddress(Firewall, "198.51.100.7"));
    }

    private async Task<ValidationStageOutput> ValidateAsync(ParseResult parseResult, PipelineOptions? options = null, WanLearner? learner = null)
    {
        var outputs = await RunAsync(learner ?? Learner(options), null, [parseResult], options);
        return Assert.Single(outputs);
    }

    private static async Task<List<ValidationStageOutput>> RunAsync(WanLearner learner, ILearnedWanStore? store, ParseResult[] events, PipelineOptions? options = null)
    {
        var outputs = new List<ValidationStageOutput>();
        var builder = new ValidationStageBuilder().WithOutputCollection(outputs).WithOptions(options ?? new PipelineOptions());
        builder.WanLearner = learner;
        builder.WanStore = store;
        var stage = builder.Build();

        await stage.StartAsync(CancellationToken.None);
        foreach (var parseResult in events)
        {
            await stage.EnqueueAsync(
                new ParsingStageOutput(
                    SyslogEvent.FromFile(Source, "x"),
                    new PatternMatchResult("x", Substitute.For<IParser>()),
                    parseResult,
                    Device: new DeviceIdentity(DeviceId, DeviceIdSource.DeviceField)),
                CancellationToken.None);
        }

        await stage.StopAsync(CancellationToken.None);
        return outputs;
    }

    private WanLearner Learner(PipelineOptions? options = null, string additionalWans = "") =>
        new(Options.Create(options ?? new PipelineOptions()), Options.Create(new RelayOptions { AdditionalWanAddresses = additionalWans }), _time, null, Substitute.For<ILogger<WanLearner>>());

    private sealed class MemoryStore : ILearnedWanStore
    {
        public LearnedWanSnapshot? Saved { get; private set; }

        public Task<LearnedWanSnapshot?> LoadAsync(CancellationToken cancellationToken) => Task.FromResult(Saved);

        public Task SaveAsync(LearnedWanSnapshot snapshot, CancellationToken cancellationToken)
        {
            Saved = snapshot;
            return Task.CompletedTask;
        }
    }
}
