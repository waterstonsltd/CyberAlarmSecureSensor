using System.Text.Json;
using CyberAlarm.SyslogRelay.Common.Models;
using CyberAlarm.SyslogRelay.Domain.DeviceIdentification;
using CyberAlarm.SyslogRelay.Domain.Parsing;
using CyberAlarm.SyslogRelay.Domain.Parsing.LinuxNetfilter;
using CyberAlarm.SyslogRelay.Domain.Upload.Services;

namespace CyberAlarm.SyslogRelay.Domain.Tests.Parsing;

public sealed class ConfiguredFieldsTests
{
    private const string KeyValueBase =
        """
        "useRegex": true,
        "sourceIpKeys": ["srcip"], "destinationIpKeys": ["dstip"],
        "sourcePortKeys": ["srcport"], "destinationPortKeys": ["dstport"],
        "protocolKeys": ["proto"], "actionKeys": ["action"], "allowActionValues": ["accept"]
        """;

    private const string FortiGateLine =
        """date=2026-12-17 devname="example-fw" devid="FGTEXAMPLE0001" type="traffic" srcintf="root" srcip=192.0.2.1 dstip=203.0.113.5 srcport=5000 dstport=53 proto=17 action="accept" tcpflags="SYN" transip=198.51.100.9""";

    public static TheoryData<string> ConfigsWithAndWithoutEachKey => new()
    {
        string.Empty,
        """, "directionRules": [{ "key": "srcintf", "values": ["root"], "direction": "Outbound" }]""",
        """, "directionRules": [{ "contains": ["_OUTPUT"], "direction": "Outbound" }]""",
        """, "deviceIdKeys": ["devid", "devname"]""",
        """, "connectionStartKeys": ["tcpflags"]""",
        """, "translatedSourceIpKeys": ["transip"]""",
        """, "useSyslogHostAsDevice": true""",
        """, "sessionLogging": true""",
    };

    [Theory]
    [MemberData(nameof(ConfigsWithAndWithoutEachKey))]
    public void Config_loads_with_and_without_each_key(string extraKeys)
    {
        var parser = new KeyValueParser();

        var result = parser.Initialise(Config(KeyValueBase + extraKeys));

        Assert.True(result.IsSuccess, Errors(result));
        Assert.True(parser.Parse(FortiGateLine).IsSuccess);
    }

    [Fact]
    public void Config_without_the_new_keys_leaves_the_new_fields_null()
    {
        var parseResult = Parse(new KeyValueParser(), KeyValueBase, FortiGateLine);

        Assert.Null(parseResult.Direction);
        Assert.Null(parseResult.DirectionSource);
        Assert.Null(parseResult.IsConnectionStart);
        Assert.Null(parseResult.TranslatedSourceIp);
        Assert.Null(Device(new KeyValueParser(), KeyValueBase, FortiGateLine));
    }

    [Theory]
    [InlineData("root")]
    [InlineData("ROOT")]
    public void Key_rule_states_the_direction_when_the_field_equals_a_value_ignoring_case(string srcintf)
    {
        var parseResult = Parse(
            new KeyValueParser(),
            KeyValueBase + """, "directionRules": [{ "key": "srcintf", "values": ["root"], "direction": "Outbound" }]""",
            FortiGateLine.Replace("srcintf=\"root\"", $"srcintf=\"{srcintf}\"", StringComparison.Ordinal));

        Assert.Equal(EventDirection.Outbound, parseResult.Direction);
        Assert.Equal(DirectionSource.Stated, parseResult.DirectionSource);
    }

    [Fact]
    public void Key_rule_can_state_inbound_for_a_utm_subtype()
    {
        var parseResult = Parse(
            new KeyValueParser(),
            KeyValueBase + """, "directionRules": [{ "key": "subtype", "values": ["anomaly", "ips"], "direction": "Inbound" }]""",
            FortiGateLine.Replace("type=\"traffic\" srcintf=\"root\"", "type=\"utm\" subtype=\"anomaly\" srcintf=\"port1\"", StringComparison.Ordinal));

        Assert.Equal(EventDirection.Inbound, parseResult.Direction);
        Assert.Equal(DirectionSource.Stated, parseResult.DirectionSource);
    }

    [Fact]
    public void No_matching_rule_leaves_the_direction_unknown()
    {
        var parseResult = Parse(
            new KeyValueParser(),
            KeyValueBase + """, "directionRules": [{ "key": "srcintf", "values": ["root"], "direction": "Outbound" }, { "contains": ["_OUTPUT"], "direction": "Outbound" }]""",
            FortiGateLine.Replace("srcintf=\"root\"", "srcintf=\"port1\"", StringComparison.Ordinal));

        Assert.Null(parseResult.Direction);
        Assert.Null(parseResult.DirectionSource);
    }

    [Fact]
    public void First_matching_rule_wins()
    {
        var parseResult = Parse(
            new KeyValueParser(),
            KeyValueBase + """, "directionRules": [{ "contains": ["type=\"traffic\""], "direction": "Inbound" }, { "key": "srcintf", "values": ["root"], "direction": "Outbound" }]""",
            FortiGateLine);

        Assert.Equal(EventDirection.Inbound, parseResult.Direction);
    }

    [Fact]
    public void Contains_rule_states_the_direction_for_netfilter_lines()
    {
        const string config =
            """
            "sourceIpKeys": ["SRC"], "destinationIpKeys": ["DST"], "sourcePortKeys": ["SPT"], "destinationPortKeys": ["DPT"],
            "protocolKeys": ["PROTO"], "actionKeys": [], "allowActionValues": ["ACCEPT"],
            "actionExtractRegex": "kernel:\\s+([A-Z]+)_.", "actionCaptureGroup": 1,
            "directionRules": [{ "contains": ["DROP_OUTPUT", "ACCEPT_OUTPUT", "REJECT_OUTPUT"], "direction": "Outbound" }]
            """;

        var outbound = Parse(new LinuxNetfilterParser(), config, "x kernel: ACCEPT_OUTPUT IN= OUT=red0 SRC=192.0.2.1 DST=203.0.113.5 PROTO=UDP SPT=5000 DPT=53");
        var forward = Parse(new LinuxNetfilterParser(), config, "x kernel: ACCEPT_FORWARD IN=red0 OUT=green0 SRC=203.0.113.5 DST=192.0.2.1 PROTO=TCP SPT=5000 DPT=443");

        Assert.Equal(EventDirection.Outbound, outbound.Direction);
        Assert.Equal(DirectionSource.Stated, outbound.DirectionSource);
        Assert.Null(forward.Direction);
    }

    [Fact]
    public void Device_keys_are_found_on_a_line_that_is_not_a_connection()
    {
        var parser = new KeyValueParser();
        Assert.True(parser.Initialise(Config(KeyValueBase + """, "deviceIdKeys": ["devid", "devname"]""")).IsSuccess);
        const string noise = """date=2026-12-17 devname="example-fw" devid="FGTEXAMPLE0001" type="event" subtype="system" msg="admin login" """;

        Assert.True(parser.Parse(noise).IsFailed);
        Assert.Equal(new DeviceIdentity("FGTEXAMPLE0001", DeviceIdSource.DeviceField, "example-fw"), ((IDeviceAwareParser)parser).FindDevice(noise));
        Assert.Null(((IDeviceAwareParser)parser).FindDevice("date=2026-12-17 type=\"event\""));
    }

    [Fact]
    public void No_device_markers_stop_the_device_being_read_from_an_unparsed_line()
    {
        var parser = new KeyValueParser();
        Assert.True(parser.Initialise(Config(KeyValueBase + """, "deviceIdKeys": ["devid"], "noDeviceIfContaining": ["type=\"securityevent\""]""")).IsSuccess);

        Assert.NotNull(((IDeviceAwareParser)parser).FindDevice("""devid="FGTEXAMPLE0001" type="event" """));
        Assert.Null(((IDeviceAwareParser)parser).FindDevice("""devid="FCTEXAMPLE0001" type="securityevent" """));
    }

    [Fact]
    public void Device_keys_give_the_serial_as_id_and_the_later_key_as_name()
    {
        var device = Device(new KeyValueParser(), KeyValueBase + """, "deviceIdKeys": ["devid", "devname"]""", FortiGateLine);

        Assert.Equal(new DeviceIdentity("FGTEXAMPLE0001", DeviceIdSource.DeviceField, "example-fw"), device);
    }

    [Theory]
    [InlineData("""devname="example-fw" """, "example-fw")]
    [InlineData("""devid="FGTEXAMPLE0001" devname="FGTEXAMPLE0001" """, "FGTEXAMPLE0001")]
    public void Device_name_is_null_when_only_one_distinct_value_is_found(string deviceFields, string expectedId)
    {
        var device = Device(
            new KeyValueParser(),
            KeyValueBase + """, "deviceIdKeys": ["devid", "devname"]""",
            deviceFields + "srcip=192.0.2.1 dstip=203.0.113.5 srcport=5000 dstport=53 proto=17 action=accept");

        Assert.Equal(new DeviceIdentity(expectedId, DeviceIdSource.DeviceField), device);
    }

    [Fact]
    public void Connection_start_and_translated_source_keys_are_read()
    {
        var parseResult = Parse(
            new KeyValueParser(),
            KeyValueBase + """, "connectionStartKeys": ["tcpflags"], "translatedSourceIpKeys": ["transip"]""",
            FortiGateLine);

        Assert.True(parseResult.IsConnectionStart);
        Assert.Equal("198.51.100.9", parseResult.TranslatedSourceIp);
    }

    [Fact]
    public void Session_logging_makes_a_line_a_connection_start_unless_flags_say_otherwise()
    {
        const string Config = KeyValueBase + """, "sessionLogging": true""";

        Assert.True(Parse(new KeyValueParser(), Config, FortiGateLine).IsConnectionStart);
        Assert.False(Parse(new KeyValueParser(), Config + """, "connectionStartKeys": ["tcpflags"]""", FortiGateLine.Replace("tcpflags=\"SYN\"", "tcpflags=\"ACK\"", StringComparison.Ordinal)).IsConnectionStart);
    }

    [Fact]
    public void Json_parser_reads_the_new_keys()
    {
        const string config =
            """
            "jsonStartToken": "firewall: ", "protocolIsNumber": true,
            "sourceIpKeys": ["src"], "destinationIpKeys": ["dst"], "sourcePortKeys": ["spt"], "destinationPortKeys": ["dpt"],
            "protocolKeys": ["proto"], "actionKeys": ["action"], "allowActionValues": ["accept"],
            "deviceIdKeys": ["host"], "translatedSourceIpKeys": ["nat_src"],
            "directionRules": [{ "key": "chain", "values": ["OUTPUT"], "direction": "Outbound" }]
            """;

        const string line = """x firewall: {"src":"192.0.2.1","dst":"203.0.113.5","spt":5000,"dpt":53,"proto":17,"action":"accept","chain":"output","host":"example-fw","nat_src":"198.51.100.9"}""";
        var parseResult = Parse(new JsonParser(), config, line);

        Assert.Equal(EventDirection.Outbound, parseResult.Direction);
        Assert.Equal("example-fw", Device(new JsonParser(), config, line)?.DeviceId);
        Assert.Equal("198.51.100.9", parseResult.TranslatedSourceIp);
    }

    [Theory]
    [InlineData("""{ "key": "srcintf", "direction": "Outbound" }""")]
    [InlineData("""{ "direction": "Outbound" }""")]
    [InlineData("""{ "key": "srcintf", "values": ["root"], "contains": ["x"], "direction": "Outbound" }""")]
    [InlineData("""{ "contains": [""], "direction": "Outbound" }""")]
    [InlineData("""{ "key": "srcintf", "values": ["root"], "direction": "Sideways" }""")]
    [InlineData("""{ "key": "srcintf", "values": ["root"] }""")]
    public void Invalid_direction_rule_fails_initialisation(string rule)
    {
        var result = new KeyValueParser().Initialise(Config(KeyValueBase + $", \"directionRules\": [{rule}]"));

        Assert.True(result.IsFailed);
    }

    [Theory]
    [InlineData("SYN", true)]
    [InlineData("syn", true)]
    [InlineData("SYN ACK", false)]
    [InlineData("SYN,ACK", false)]
    [InlineData("ACK", false)]
    [InlineData("ACK PSH", false)]
    [InlineData("FIN", false)]
    [InlineData("RST", false)]
    [InlineData("S", true)]
    [InlineData("SA", false)]
    [InlineData("A", false)]
    [InlineData("PA", false)]
    [InlineData("FA", false)]
    [InlineData("R", false)]
    [InlineData("none", null)]
    public void Tcp_flags_say_whether_the_packet_starts_a_connection(string flags, bool? expected)
    {
        Assert.Equal(expected, ConfiguredFields.ToConnectionStart(flags));
    }

    [Theory]
    [InlineData("CN=gw-example,O=mgmt.example.abc123", "gw-example")]
    [InlineData("CN\\=gw-example,O\\=mgmt.example.abc123", "gw-example")]
    [InlineData("CN\\=gw-example", "gw-example")]
    [InlineData("O=mgmt.example,cn = gw-example ,OU=x", "gw-example")]
    [InlineData("CN=gw\\, example,O=x", "gw, example")]
    [InlineData("O=mgmt.example,OU=x", null)]
    [InlineData("CN=,O=x", null)]
    public void Distinguished_name_gives_its_common_name(string value, string? expected)
    {
        Assert.True(DistinguishedName.IsDistinguishedName(value));
        Assert.Equal(expected, DistinguishedName.GetCommonName(value));
    }

    [Theory]
    [InlineData("gw-example")]
    [InlineData("192.0.2.1")]
    [InlineData("")]
    public void A_plain_value_is_not_a_distinguished_name(string value)
    {
        Assert.False(DistinguishedName.IsDistinguishedName(value));
    }

    private const string CheckPointConfig =
        """"
        "useRegex": true, "regexPatternOverride": "(\\w+):\\s*(?:\"([^\"]*)\"|([^;\\]\\s]+))",
        "sourceIpKeys": ["src"], "destinationIpKeys": ["dst"], "sourcePortKeys": ["s_port"], "destinationPortKeys": ["service"],
        "protocolKeys": ["proto"], "actionKeys": ["action"], "allowActionValues": ["Accept"],
        "deviceIdKeys": ["origin", "originsicname"]
        """";

    private static string CheckPointLine(string? originsicname) =>
        "<134>1 2026-12-17T10:00:00Z example-cp CheckPoint 1 - [action:\"Accept\"; origin:\"192.0.2.10\"; "
        + (originsicname is null ? string.Empty : $"originsicname:\"{originsicname}\"; ")
        + "src:\"198.51.100.5\"; dst:\"203.0.113.5\"; proto:\"6\"; service:\"443\"; s_port:\"51000\"]";

    [Theory]
    [InlineData("CN=gw-example,O=mgmt.example.abc123", "gw-example")]
    [InlineData("CN=gw-example,OU=a,O=mgmt.example.abc123", "gw-example")]
    [InlineData("CN\\=gw-example,O\\=mgmt.example.abc123", "gw-example")]
    [InlineData("O=mgmt.example.abc123", null)]
    [InlineData("not-a-distinguished-name", "not-a-distinguished-name")]
    [InlineData(null, null)]
    public void Check_point_name_is_the_common_name_of_originsicname_and_the_id_stays_the_origin(string? originsicname, string? expectedName)
    {
        var device = Device(new KeyValueParser(), CheckPointConfig, CheckPointLine(originsicname));

        Assert.Equal(new DeviceIdentity("192.0.2.10", DeviceIdSource.DeviceField, expectedName), device);
        Assert.Equal(SourceGrouper.DeviceHash("192.0.2.10"), SourceGrouper.DeviceHash(device!.DeviceId));
    }

    [Fact]
    public void An_unusable_check_point_name_is_dropped_and_the_origin_is_kept()
    {
        var log = CheckPointLine($"CN={new string('a', 256)},O=x");
        var device = Device(new KeyValueParser(), CheckPointConfig, log);

        var identity = DeviceIdentityResolver.Resolve(SyslogEvent.Create(IngestionMethod.Udp, "192.0.2.1", log), device, false);

        Assert.Equal(new DeviceIdentity("192.0.2.10", DeviceIdSource.DeviceField), identity);
    }

    private static string Errors(FluentResults.IResultBase result) => string.Join("; ", result.Errors.Select(e => e.Message));

    private static object Config(string body) => JsonSerializer.Deserialize<object>("{" + body + "}")!;

    private static DeviceIdentity? Device(IDeviceAwareParser parser, string config, string line)
    {
        var initialised = ((IParser)parser).Initialise(Config(config));
        Assert.True(initialised.IsSuccess, Errors(initialised));

        var result = parser.Parse(line, out var device);
        Assert.True(result.IsSuccess, Errors(result));
        return device;
    }

    private static ParseResult Parse(IParser parser, string config, string line)
    {
        var initialised = parser.Initialise(Config(config));
        Assert.True(initialised.IsSuccess, Errors(initialised));

        var result = parser.Parse(line);
        Assert.True(result.IsSuccess, Errors(result));
        return result.Value;
    }
}
