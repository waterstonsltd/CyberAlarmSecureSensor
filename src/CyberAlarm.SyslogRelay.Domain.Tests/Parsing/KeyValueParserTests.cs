using System.Text.Json;
using CyberAlarm.SyslogRelay.Common.Models;
using CyberAlarm.SyslogRelay.Common.Models.ParserConfiguration;
using CyberAlarm.SyslogRelay.Domain.Extensions;
using CyberAlarm.SyslogRelay.Domain.Parsing;
using CyberAlarm.SyslogRelay.Domain.Tests.Builders;

namespace CyberAlarm.SyslogRelay.Domain.Tests.Parsing;

public sealed class KeyValueParserTests
{
    private readonly KeyValueParser _unitUnderTest = new();

    [Fact]
    public void Initialise_should_fail_when_config_is_not_a_valid_object_type()
    {
        // Act
        var result = _unitUnderTest.Initialise(1);

        // Assert
        Assert.True(result.IsFailed);
        Assert.Equal("Failed to parse config.", result.ErrorMessage);
    }

    [Fact]
    public void Initialise_should_fail_when_config_is_a_json_element_with_incorrect_structure()
    {
        // Arrange
        var config = JsonSerializer.Deserialize<object>("{\"x\":1}");

        // Act
        var result = _unitUnderTest.Initialise(config);

        // Assert
        Assert.True(result.IsFailed);
        Assert.Contains("JSON deserialization", result.ErrorMessage);
        Assert.Contains("was missing required properties", result.ErrorMessage);
    }

    [Fact]
    public void Initialise_should_succeed_when_config_is_a_valid_type()
    {
        // Arrange
        var config = new KeyValueParserConfigBuilder().Build();

        // Act
        var result = _unitUnderTest.Initialise(config);

        // Assert
        Assert.True(result.IsSuccess);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void Parse_should_throw_when_log_is_empty(string? log)
    {
        // Act & Assert
        Assert.ThrowsAny<ArgumentException>(() => _unitUnderTest.Parse(log!));
    }

    [Fact]
    public void Parse_should_throw_when_it_has_not_been_initialised()
    {
        // Act & Assert
        Assert.ThrowsAny<ArgumentNullException>(() => _unitUnderTest.Parse(Guid.NewGuid().ToString()));
    }

    [Fact]
    public void Parse_should_fail_when_log_has_incorrect_format()
    {
        // Arrange
        var config = new KeyValueParserConfigBuilder().Build();
        _unitUnderTest.Initialise(config);

        // Act
        var result = _unitUnderTest.Parse(Guid.NewGuid().ToString());

        // Assert
        Assert.True(result.IsFailed);
        Assert.Equal("Log format is invalid.", result.ErrorMessage);
    }

    [Theory]
    [InlineData("dstip=x srcport=x dstport=x protocol=x action=x")]
    [InlineData("srcip=x srcport=x dstport=x protocol=x action=x")]
    [InlineData("srcip=x dstip=x srcport=x protocol=x action=x")]
    [InlineData("srcip=x dstip=x dstport=x protocol=x action=x")]
    [InlineData("srcip=x dstip=x srcport=x dstport=x action=x")]
    [InlineData("srcip=x dstip=x srcport=x dstport=x protocol=x")]
    public void Parse_should_fail_when_log_does_not_contain_required_value(string log)
    {
        // Arrange
        var config = new KeyValueParserConfigBuilder()
            .WithSourceIpKeys("srcip")
            .WithDestinationIpKeys("dstip")
            .WithSourcePortKeys("srcport")
            .WithDestinationPortKeys("dstport")
            .WithProtocolKeys("proto")
            .WithActionKeys("action")
            .Build();
        _unitUnderTest.Initialise(config);

        // Act
        var result = _unitUnderTest.Parse(log);

        // Assert
        Assert.True(result.IsFailed);
        Assert.Equal("Failed to parse event.", result.ErrorMessage);
    }

    [Theory]
    [MemberData(nameof(TestLogsOptional), MemberType = typeof(KeyValueParserTests))]
    public void Parse_should_succeed_when_log_does_not_contain_optional_value(string log, ParseResult parseResult)
    {
        // Arrange
        var config = new KeyValueParserConfigBuilder()
            .UseRegex(true)
            .WithSourceIpKeys("srcip")
            .WithDestinationIpKeys("dstip")
            .WithSourcePortKeys("srcport")
            .WithDestinationPortKeys("dstport")
            .WithProtocolKeys("proto")
            .WithActionKeys("action")
            .WithActionValues(["allow"], ["deny"])
            .WithOptional()
            .Build();
        _unitUnderTest.Initialise(config);

        // Act
        var result = _unitUnderTest.Parse(log);

        // Assert
        Assert.True(result.IsSuccess);
        Assert.Equal(parseResult, result.Value);
    }

    [Theory]
    [MemberData(nameof(FortigateTestLogs), MemberType = typeof(KeyValueParserTests))]
    [MemberData(nameof(SophosTestLogs), MemberType = typeof(KeyValueParserTests))]
    [MemberData(nameof(SophosXgsTestLogs), MemberType = typeof(KeyValueParserTests))]
    [MemberData(nameof(SophosUtmTestLogs), MemberType = typeof(KeyValueParserTests))]
    [MemberData(nameof(TotalBytesTestLogs), MemberType = typeof(KeyValueParserTests))]
    [MemberData(nameof(CiscoFirepowerTestLogs), MemberType = typeof(KeyValueParserTests))]
    [MemberData(nameof(CheckPointTestLogs), MemberType = typeof(KeyValueParserTests))]
    public void Parse_should_succeed_when_log_has_correct_format(KeyValueParserConfig config, string log, ParseResult parseResult)
    {
        // Arrange
        _unitUnderTest.Initialise(config);

        // Act
        var result = _unitUnderTest.Parse(log);

        // Assert
        Assert.True(result.IsSuccess);
        Assert.Equal(parseResult, result.Value);
    }

    [Fact]
    public void Parse_should_use_regex_and_succeed_when_regex_pattern_override_is_provided()
    {
        // Arrange
        var config = new KeyValueParserConfigBuilder()
            .WithRegexPatternOverride(@"\s*([^|,\s]+)\s*\|\s*(?:""([^""]*)""|([^,]*?))\s*(?:,|$)")
            .WithSourceIpKeys("srcip")
            .WithDestinationIpKeys("dstip")
            .WithOptional()
            .Build();
        _unitUnderTest.Initialise(config);

        // Act
        var result = _unitUnderTest.Parse(@"x, srcip | x , dstip | ""x, y | z"", x");

        // Assert
        Assert.True(result.IsSuccess);
        Assert.Equal(new ParseResult("x", "x, y | z", null, null, EventProtocol.Unknown, EventAction.Unknown), result.Value);
    }

    [Fact]
    public void Parse_should_use_delimiters_and_succeed_when_different_delimiters_are_provided()
    {
        // Arrange
        var config = new KeyValueParserConfigBuilder()
            .WithDelimiters(",", "|")
            .WithSourceIpKeys("srcip")
            .WithOptional()
            .Build();
        _unitUnderTest.Initialise(config);

        // Act
        var result = _unitUnderTest.Parse(@"x, srcip|x , x");

        // Assert
        Assert.True(result.IsSuccess);
        Assert.Equal(new ParseResult("x", null, null, null, EventProtocol.Unknown, EventAction.Unknown), result.Value);
    }

    public static TheoryData<string, ParseResult> TestLogsOptional =>
        new()
        {
            {
                "x srcip=192.0.2.1 srcport=1234 dstport=4321 proto=6 action=\"allow\" x",
                new("192.0.2.1", null, 1234, 4321, EventProtocol.Tcp, EventAction.Allow)
            },
            {
                "x srcip=192.0.2.1 dstip=10.0.1.50 dstport=4321 proto=6 action=\"allow\" x",
                new("192.0.2.1", "10.0.1.50", null, 4321, EventProtocol.Tcp, EventAction.Allow)
            },
            {
                "x srcip=192.0.2.1 srcport=1234 dstip=10.0.1.50 proto=6 action=\"allow\" x",
                new("192.0.2.1", "10.0.1.50", 1234, null, EventProtocol.Tcp, EventAction.Allow)
            },
            {
                "x srcip=192.0.2.1 srcport=1234 dstip=10.0.1.50 dstport=4321 action=\"allow\" x",
                new("192.0.2.1", "10.0.1.50", 1234, 4321, EventProtocol.Unknown, EventAction.Allow)
            },
            {
                "x srcip=192.0.2.1 srcport=1234 dstip=10.0.1.50 dstport=4321 proto=6 x",
                new("192.0.2.1", "10.0.1.50", 1234, 4321, EventProtocol.Tcp, EventAction.Unknown)
            },
        };

    public static TheoryData<KeyValueParserConfig, string, ParseResult> FortigateTestLogs()
    {
        var config = new KeyValueParserConfigBuilder()
            .UseRegex(true)
            .WithSourceIpKeys("srcip")
            .WithDestinationIpKeys("dstip")
            .WithSourcePortKeys("srcport")
            .WithDestinationPortKeys("dstport")
            .WithProtocolKeys("proto")
            .WithActionKeys("action")
            .WithActionValues(
                allowValues: ["accept", "pass", "passthrough", "exempt"],
                denyValues: ["deny", "blocked"],
                closeValues: ["close"],
                resetValues: ["server-rst", "client-rst"],
                timeoutValues: ["timeout"])
            .WithDurationKeys(isSeconds: true, "duration")
            .WithBytesKeys(["sentbyte"], ["rcvdbyte"])
            .WithOptional(sourcePort: true, destinationPort: true)
            .Build();

        return new()
        {
            {
                config,
                "x srcip=192.0.2.1 srcport=1234 dstip=10.0.1.50 dstport=4321 proto=6 action=\"close\" duration=\"196\" sentbyte=8118 rcvdbyte=2456 x",
                new("192.0.2.1", "10.0.1.50", 1234, 4321, EventProtocol.Tcp, EventAction.Close, TimeSpan.FromSeconds(196), 10574)
            },
            {
                config,
                "x srcip=192.0.2.1 srcport=1234 dstip=10.0.1.50 dstport=4321 proto=6 action=\"accept\" duration=0 sentbyte=1234 rcvdbyte=0 x",
                new("192.0.2.1", "10.0.1.50", 1234, 4321, EventProtocol.Tcp, EventAction.Allow, TimeSpan.FromSeconds(0), 1234)
            },
            {
                config,
                "x srcip=192.0.2.1 srcport=1234 dstip=10.0.1.50 dstport=4321 proto=6 action=\"timeout\" x",
                new("192.0.2.1", "10.0.1.50", 1234, 4321, EventProtocol.Tcp, EventAction.Timeout)
            },
            {
                config,
                "x srcip=192.0.2.1 srcport=1234 dstip=10.0.1.50 dstport=4321 proto=6 action=\"server-rst\" x",
                new("192.0.2.1", "10.0.1.50", 1234, 4321, EventProtocol.Tcp, EventAction.Reset)
            },
            {
                config,
                "x srcip=192.0.2.1 srcport=1234 dstip=10.0.1.50 dstport=4321 proto=6 action=\"client-rst\" x",
                new("192.0.2.1", "10.0.1.50", 1234, 4321, EventProtocol.Tcp, EventAction.Reset)
            },
            {
                config,
                "x srcip=192.0.2.1 srcport=1234 dstip=10.0.1.50 dstport=4321 proto=6 action=\"deny\" x",
                new("192.0.2.1", "10.0.1.50", 1234, 4321, EventProtocol.Tcp, EventAction.Deny)
            },
            {
                config,
                "x srcip=192.0.2.1 srcport=1234 dstip=10.0.1.50 dstport=4321 proto=6 action=\"blocked\" x",
                new("192.0.2.1", "10.0.1.50", 1234, 4321, EventProtocol.Tcp, EventAction.Deny)
            },
            {
                config,
                "x srcip=192.0.2.1 srcport=1234 dstip=10.0.1.50 dstport=4321 proto=6 action=\"pass\" x",
                new("192.0.2.1", "10.0.1.50", 1234, 4321, EventProtocol.Tcp, EventAction.Allow)
            },
            {
                config,
                "x srcip=192.0.2.1 srcport=1234 dstip=10.0.1.50 dstport=4321 proto=6 action=\"passthrough\" x",
                new("192.0.2.1", "10.0.1.50", 1234, 4321, EventProtocol.Tcp, EventAction.Allow)
            },
            {
                config,
                "x srcip=192.0.2.1 srcport=1234 dstip=10.0.1.50 dstport=4321 proto=6 action=\"exempt\" x",
                new("192.0.2.1", "10.0.1.50", 1234, 4321, EventProtocol.Tcp, EventAction.Allow)
            },
            // ICMP / PING traffic has no srcport or dstport
            {
                config,
                "x srcip=10.0.0.1 identifier=8 dstip=10.0.0.2 proto=1 action=\"accept\" duration=60 sentbyte=52 rcvdbyte=52 x",
                new("10.0.0.1", "10.0.0.2", null, null, EventProtocol.Icmp, EventAction.Allow, TimeSpan.FromSeconds(60), 104)
            },
            {
                config,
                "x srcip=10.0.0.1 identifier=8 dstip=10.0.0.2 proto=1 action=\"deny\" duration=0 sentbyte=0 rcvdbyte=0 x",
                new("10.0.0.1", "10.0.0.2", null, null, EventProtocol.Icmp, EventAction.Deny, TimeSpan.FromSeconds(0), 0)
            },
        };
    }

    public static TheoryData<KeyValueParserConfig, string, ParseResult> SophosTestLogs()
    {
        var config = new KeyValueParserConfigBuilder()
            .UseRegex(true)
            .WithSourceIpKeys("src_ip")
            .WithDestinationIpKeys("dst_ip")
            .WithSourcePortKeys("src_port")
            .WithDestinationPortKeys("dst_port")
            .WithProtocolKeys("protocol")
            .WithActionKeys("log_subtype", "status")
            .WithActionValues(
                allowValues: ["Accept", "Allow", "Allowed"],
                denyValues: ["block", "blocked", "deny", "denied"],
                dropValues: ["drop", "dropped"])
            .Build();

        return new()
        {
            {
                config,
                "x status=\"Allow\" src_ip=192.0.2.1 dst_ip=10.0.1.50 protocol=\"TCP\" src_port=1234 dst_port=4321 x",
                new("192.0.2.1", "10.0.1.50", 1234, 4321, EventProtocol.Tcp, EventAction.Allow)
            },
            {
                config,
                "x status=\"\" log_subtype=\"Denied\" src_ip=192.0.2.1 dst_ip=10.0.1.50 protocol=\"TCP\" src_port=1234 dst_port=4321 x",
                new("192.0.2.1", "10.0.1.50", 1234, 4321, EventProtocol.Tcp, EventAction.Deny)
            },
            {
                config,
                "x status=\"Deny\" src_ip=192.0.2.1 dst_ip=10.0.1.50 protocol=\"TCP\" src_port=1234 dst_port=4321 x",
                new("192.0.2.1", "10.0.1.50", 1234, 4321, EventProtocol.Tcp, EventAction.Deny)
            },
            {
                config,
                "x log_subtype=\"Accept\" src_ip=192.0.2.1 dst_ip=10.0.1.50 protocol=\"TCP\" src_port=1234 dst_port=4321 x",
                new("192.0.2.1", "10.0.1.50", 1234, 4321, EventProtocol.Tcp, EventAction.Allow)
            },
            {
                config,
                "x log_subtype=\"Allowed\" src_ip=192.0.2.1 dst_ip=10.0.1.50 protocol=\"TCP\" src_port=1234 dst_port=4321 x",
                new("192.0.2.1", "10.0.1.50", 1234, 4321, EventProtocol.Tcp, EventAction.Allow)
            },
            {
                config,
                "x log_subtype=\"Block\" src_ip=192.0.2.1 dst_ip=10.0.1.50 protocol=\"TCP\" src_port=1234 dst_port=4321 x",
                new("192.0.2.1", "10.0.1.50", 1234, 4321, EventProtocol.Tcp, EventAction.Deny)
            },
            {
                config,
                "x log_subtype=\"Blocked\" src_ip=192.0.2.1 dst_ip=10.0.1.50 protocol=\"TCP\" src_port=1234 dst_port=4321 x",
                new("192.0.2.1", "10.0.1.50", 1234, 4321, EventProtocol.Tcp, EventAction.Deny)
            },
            {
                config,
                "x log_subtype=\"Denied\" src_ip=192.0.2.1 dst_ip=10.0.1.50 protocol=\"TCP\" src_port=1234 dst_port=4321 x",
                new("192.0.2.1", "10.0.1.50", 1234, 4321, EventProtocol.Tcp, EventAction.Deny)
            },
            {
                config,
                "x log_subtype=\"Detect\" src_ip=192.0.2.1 dst_ip=10.0.1.50 protocol=\"TCP\" src_port=1234 dst_port=4321 x",
                new("192.0.2.1", "10.0.1.50", 1234, 4321, EventProtocol.Tcp, EventAction.Unknown)
            },
            {
                config,
                "x log_subtype=\"Drop\" src_ip=192.0.2.1 dst_ip=10.0.1.50 protocol=\"TCP\" src_port=1234 dst_port=4321 x",
                new("192.0.2.1", "10.0.1.50", 1234, 4321, EventProtocol.Tcp, EventAction.Drop)
            },
            {
                config,
                "x log_subtype=\"Dropped\" src_ip=192.0.2.1 dst_ip=10.0.1.50 protocol=\"TCP\" src_port=1234 dst_port=4321 x",
                new("192.0.2.1", "10.0.1.50", 1234, 4321, EventProtocol.Tcp, EventAction.Drop)
            },
        };
    }

    public static TheoryData<KeyValueParserConfig, string, ParseResult> SophosXgsTestLogs()
    {
        // Sophos XGS uses the same key-value format as Sophos XG (src_ip, dst_ip, etc.)
        // but device_model is "XGS..." instead of "SF..."
        var config = new KeyValueParserConfigBuilder()
            .UseRegex(true)
            .WithSourceIpKeys("src_ip")
            .WithDestinationIpKeys("dst_ip")
            .WithSourcePortKeys("src_port")
            .WithDestinationPortKeys("dst_port")
            .WithProtocolKeys("protocol")
            .WithActionKeys("status", "log_subtype")
            .WithActionValues(
                allowValues: ["Accept", "Allow", "Allowed"],
                denyValues: ["block", "blocked", "deny", "denied", "detect"],
                dropValues: ["drop", "dropped"])
            .WithOptional(sourcePort: true, destinationPort: true)
            .Build();

        return new()
        {
            // XGS3300 firewall rule - Allowed (from Pool Academy CA sample data)
            {
                config,
                "<134>device_name=\"XGS3300\" timestamp=\"2026-05-22T09:19:39+0100\" device_model=\"XGS3300\" device_serial_id=\"X33008PPYQQPJFE\" log_id=\"010101600001\" log_type=\"Firewall\" log_component=\"Firewall Rule\" log_subtype=\"Allowed\" log_version=1 severity=\"Information\" fw_rule_id=\"4\" fw_rule_name=\"Allow Unifi\" fw_rule_section=\"Local rule\" nat_rule_id=\"2\" nat_rule_name=\"Default SNAT IPv4\" fw_rule_type=\"USER\" gw_id_request=3 gw_name_request=\"Zen Cisco router WAN\" ether_type=\"Unknown (0x0000)\" in_interface=\"Port1\" out_interface=\"Port4\" src_mac=\"38:21:C7:5A:7A:62\" dst_mac=\"7C:5A:1C:CB:A9:4F\" src_ip=\"10.0.86.223\" src_country=\"R1\" dst_ip=\"17.250.81.26\" dst_country=\"GBR\" protocol=\"UDP\" src_port=60248 dst_port=443 src_trans_ip=\"51.148.45.81\" src_zone_type=\"LAN\" src_zone=\"LAN\" dst_zone_type=\"WAN\" dst_zone=\"WAN\" con_event=\"Start\" con_id=\"3039717960\" hb_status=\"No Heartbeat\" app_resolved_by=\"Signature\" app_is_cloud=\"FALSE\" qualifier=\"New\" in_display_interface=\"Port1\" out_display_interface=\"Port4 - Zen - Data WAN\" log_occurrence=\"1\"",
                new("10.0.86.223", "17.250.81.26", 60248, 443, EventProtocol.Udp, EventAction.Allow)
            },
            // XGS3300 firewall rule - TCP Allowed
            {
                config,
                "<134>device_name=\"XGS3300\" timestamp=\"2026-05-22T09:19:39+0100\" device_model=\"XGS3300\" device_serial_id=\"X33008PPYQQPJFE\" log_id=\"010101600001\" log_type=\"Firewall\" log_component=\"Firewall Rule\" log_subtype=\"Allowed\" log_version=1 severity=\"Information\" fw_rule_id=\"2\" fw_rule_name=\"Default - Base LAN <> WAN & IPS\" fw_rule_section=\"Local rule\" nat_rule_id=\"2\" nat_rule_name=\"Default SNAT IPv4\" fw_rule_type=\"USER\" gw_id_request=3 gw_name_request=\"Zen Cisco router WAN\" ether_type=\"Unknown (0x0000)\" in_interface=\"Port1\" out_interface=\"Port4\" src_mac=\"38:21:C7:5A:7A:62\" dst_mac=\"7C:5A:1C:CB:A9:4F\" src_ip=\"10.0.86.223\" src_country=\"R1\" dst_ip=\"17.250.81.26\" dst_country=\"GBR\" protocol=\"TCP\" src_port=64341 dst_port=443 src_trans_ip=\"51.148.45.81\" src_zone_type=\"LAN\" src_zone=\"LAN\" dst_zone_type=\"WAN\" dst_zone=\"WAN\" con_event=\"Start\" con_id=\"3898250774\" hb_status=\"No Heartbeat\" app_resolved_by=\"Signature\" app_is_cloud=\"FALSE\" qualifier=\"New\" in_display_interface=\"Port1\" out_display_interface=\"Port4 - Zen - Data WAN\" log_occurrence=\"1\"",
                new("10.0.86.223", "17.250.81.26", 64341, 443, EventProtocol.Tcp, EventAction.Allow)
            },
            // XGS - Denied action
            {
                config,
                "<134>device_name=\"XGS3300\" device_model=\"XGS3300\" log_type=\"Firewall\" log_component=\"Firewall Rule\" log_subtype=\"Denied\" src_ip=\"192.168.1.100\" dst_ip=\"8.8.8.8\" protocol=\"TCP\" src_port=54321 dst_port=80",
                new("192.168.1.100", "8.8.8.8", 54321, 80, EventProtocol.Tcp, EventAction.Deny)
            },
            // XGS - Dropped action
            {
                config,
                "<134>device_name=\"XGS3300\" device_model=\"XGS3300\" log_type=\"Firewall\" log_component=\"Firewall Rule\" log_subtype=\"Dropped\" src_ip=\"10.0.0.50\" dst_ip=\"203.0.113.1\" protocol=\"UDP\" src_port=12345 dst_port=53",
                new("10.0.0.50", "203.0.113.1", 12345, 53, EventProtocol.Udp, EventAction.Drop)
            },
            // XGS - ICMP (no ports)
            {
                config,
                "<134>device_name=\"XGS3300\" device_model=\"XGS3300\" log_type=\"Firewall\" log_component=\"Firewall Rule\" log_subtype=\"Allowed\" src_ip=\"10.0.1.5\" dst_ip=\"10.0.1.1\" protocol=\"ICMP\"",
                new("10.0.1.5", "10.0.1.1", null, null, EventProtocol.Icmp, EventAction.Allow)
            },
        };
    }

    public static TheoryData<KeyValueParserConfig, string, ParseResult> SophosUtmTestLogs()
    {
        var config = new KeyValueParserConfigBuilder()
            .UseRegex(true)
            .WithSourceIpKeys("srcip")
            .WithDestinationIpKeys("dstip")
            .WithSourcePortKeys("srcport")
            .WithDestinationPortKeys("dstport")
            .WithProtocolKeys("proto")
            .WithActionKeys("action")
            .WithActionValues(
                allowValues: ["accept", "alert"],
                denyValues: ["ICMP flood", "reject", "SYN flood", "UDP flood"],
                dropValues: ["drop"])
            .Build();

        return new()
        {
            {
                config,
                "x action=\"accept\" srcip=\"192.0.2.1\" dstip=\"10.0.1.50\" proto=\"6\" srcport=\"1234\" dstport=\"4321\" x",
                new("192.0.2.1", "10.0.1.50", 1234, 4321, EventProtocol.Tcp, EventAction.Allow)
            },
            {
                config,
                "x action=\"drop\" srcip=\"192.0.2.1\" dstip=\"10.0.1.50\" proto=\"6\" srcport=\"1234\" dstport=\"4321\" x",
                new("192.0.2.1", "10.0.1.50", 1234, 4321, EventProtocol.Tcp, EventAction.Drop)
            },
            {
                config,
                "x action=\"reject\" srcip=\"192.0.2.1\" dstip=\"10.0.1.50\" proto=\"6\" srcport=\"1234\" dstport=\"4321\" x",
                new("192.0.2.1", "10.0.1.50", 1234, 4321, EventProtocol.Tcp, EventAction.Deny)
            },
            {
                config,
                "x action=\"UDP flood\" srcip=\"192.0.2.1\" dstip=\"10.0.1.50\" proto=\"6\" srcport=\"1234\" dstport=\"4321\" x",
                new("192.0.2.1", "10.0.1.50", 1234, 4321, EventProtocol.Tcp, EventAction.Deny)
            },
            {
                config,
                "x action=\"SYN flood\" srcip=\"192.0.2.1\" dstip=\"10.0.1.50\" proto=\"6\" srcport=\"1234\" dstport=\"4321\" x",
                new("192.0.2.1", "10.0.1.50", 1234, 4321, EventProtocol.Tcp, EventAction.Deny)
            },
            {
                config,
                "x action=\"ICMP flood\" srcip=\"192.0.2.1\" dstip=\"10.0.1.50\" proto=\"6\" srcport=\"1234\" dstport=\"4321\" x",
                new("192.0.2.1", "10.0.1.50", 1234, 4321, EventProtocol.Tcp, EventAction.Deny)
            },
            {
                config,
                "x action=\"alert\" srcip=\"192.0.2.1\" dstip=\"10.0.1.50\" proto=\"6\" srcport=\"1234\" dstport=\"4321\" x",
                new("192.0.2.1", "10.0.1.50", 1234, 4321, EventProtocol.Tcp, EventAction.Allow)
            },
        };
    }

    public static TheoryData<KeyValueParserConfig, string, ParseResult> TotalBytesTestLogs()
    {
        var config = new KeyValueParserConfigBuilder()
            .WithSourceIpKeys("srcip")
            .WithDestinationIpKeys("dstip")
            .WithSourcePortKeys("srcport")
            .WithDestinationPortKeys("dstport")
            .WithProtocolKeys("proto")
            .WithActionKeys("action")
            .WithActionValues(["allow"], ["deny"])
            .WithTotalBytesKeys("totalbytes")
            .Build();

        return new()
        {
            {
                config,
                "x srcip=192.0.2.1 srcport=1234 dstip=10.0.1.50 dstport=4321 proto=6 action=allow totalbytes=5000 x",
                new("192.0.2.1", "10.0.1.50", 1234, 4321, EventProtocol.Tcp, EventAction.Allow, null, 5000)
            },
            {
                config,
                "x srcip=192.0.2.1 srcport=1234 dstip=10.0.1.50 dstport=4321 proto=6 action=allow x",
                new("192.0.2.1", "10.0.1.50", 1234, 4321, EventProtocol.Tcp, EventAction.Allow)
            },
        };
    }

    public static TheoryData<KeyValueParserConfig, string, ParseResult> CiscoFirepowerTestLogs()
    {
        var config = new KeyValueParserConfigBuilder()
            .WithRegexPatternOverride(@"(\w+):\s+(?:""([^""]*)""|([^,\s]+))")
            .WithSourceIpKeys("SrcIP")
            .WithDestinationIpKeys("DstIP")
            .WithSourcePortKeys("SrcPort")
            .WithDestinationPortKeys("DstPort")
            .WithProtocolKeys("Protocol")
            .WithActionKeys("AccessControlRuleAction")
            .WithActionValues(
                allowValues: ["Allow"],
                denyValues: ["Block"])
            .WithDurationKeys(isSeconds: true, "ConnectionDuration")
            .WithBytesKeys(["InitiatorBytes"], ["ResponderBytes"])
            .Build();

        return new()
        {
            // 430002 Block: no ConnectionDuration, zero bytes
            {
                config,
                "<113>2026-02-12T14:05:27Z cisco-firepower.internal.cloudapp.net  %FTD-1-430002: EventPriority: Low, AccessControlRuleAction: Block, SrcIP: 10.20.1.4, DstIP: 85.30.190.138, SrcPort: 60846, DstPort: 22, Protocol: tcp, InitiatorBytes: 0, ResponderBytes: 0",
                new("10.20.1.4", "85.30.190.138", 60846, 22, EventProtocol.Tcp, EventAction.Deny, null, 0)
            },
            // 430003 Allow: ConnectionDuration and bytes present
            {
                config,
                "<113>2026-02-12T14:05:47Z cisco-firepower.internal.cloudapp.net  %FTD-1-430003: EventPriority: Low, AccessControlRuleAction: Allow, SrcIP: 10.20.1.5, DstIP: 23.51.98.7, SrcPort: 59578, DstPort: 80, Protocol: tcp, ConnectionDuration: 61, InitiatorBytes: 244, ResponderBytes: 726",
                new("10.20.1.5", "23.51.98.7", 59578, 80, EventProtocol.Tcp, EventAction.Allow, TimeSpan.FromSeconds(61), 970)
            },
            // 430002 Allow: short-lived connection, no ConnectionDuration
            {
                config,
                "<113>2026-02-12T13:39:27Z cisco-firepower.internal.cloudapp.net  %FTD-1-430002: EventPriority: Low, AccessControlRuleAction: Allow, SrcIP: 10.20.1.5, DstIP: 20.242.181.0, SrcPort: 58934, DstPort: 443, Protocol: tcp, InitiatorBytes: 120, ResponderBytes: 66",
                new("10.20.1.5", "20.242.181.0", 58934, 443, EventProtocol.Tcp, EventAction.Allow, null, 186)
            },
            // UDP protocol
            {
                config,
                "<113>2026-02-12T13:40:00Z cisco-firepower.internal.cloudapp.net  %FTD-1-430002: EventPriority: Low, AccessControlRuleAction: Allow, SrcIP: 10.20.1.4, DstIP: 52.123.242.19, SrcPort: 55641, DstPort: 443, Protocol: udp, InitiatorBytes: 1292, ResponderBytes: 0",
                new("10.20.1.4", "52.123.242.19", 55641, 443, EventProtocol.Udp, EventAction.Allow, null, 1292)
            },
        };
    }

    public static TheoryData<KeyValueParserConfig, string, ParseResult> CheckPointTestLogs()
    {
        // Mirrors the real Check Point pattern from docs/parsers/checkpoint.json
        var config = new KeyValueParserConfigBuilder()
            .UseRegex(true)
            .WithRegexPatternOverride("(\\w+):\\s*(?:\"([^\"]*)\"|([^;\\]\\s]+))")
            .WithSourceIpKeys("src")
            .WithDestinationIpKeys("dst")
            .WithSourcePortKeys("s_port")
            .WithDestinationPortKeys("service")
            .WithProtocolKeys("proto")
            .WithActionKeys("action", "rule_action")
            .WithActionValues(
                allowValues: ["Accept", "Allow"],
                denyValues: ["Prevent", "Reject", "Block"],
                dropValues: ["Drop"])
            .WithDurationKeys(isSeconds: true, "duration")
            .WithTotalBytesKeys("bytes")
            .WithOptional(sourcePort: true, destinationPort: true)
            .Build();

        return new()
        {
            {
                config,
                "<134>1 2026-01-01T00:00:00Z host CheckPoint 1 - [action:\"Allow\"; dst:\"192.0.2.10\"; proto:\"6\"; s_port:\"50000\"; service:\"443\"; src:\"10.0.0.5\"]",
                new("10.0.0.5", "192.0.2.10", 50000, 443, EventProtocol.Tcp, EventAction.Allow)
            },
            {
                config,
                "<134>1 2026-01-01T00:00:00Z host CheckPoint 1 - [action:\"Block\"; dst:\"10.0.0.5\"; proto:\"6\"; s_port:\"50000\"; service:\"22\"; src:\"198.51.100.7\"]",
                new("198.51.100.7", "10.0.0.5", 50000, 22, EventProtocol.Tcp, EventAction.Deny)
            },
            // UDP Accept, sourced from a real relay capture (RawData)
            {
                config,
                "<134>1 2026-09-14T09:08:59Z flscpmgmtaz001 CheckPoint 11918 - [action:\"Accept\"; conn_direction:\"Internal\"; ifdir:\"inbound\"; ifname:\"eth1\"; origin:\"172.21.12.4\"; dst:\"172.19.1.20\"; rule_action:\"Accept\"; rule_name:\"Allw HTTPS for ZScaler\"; proto:\"17\"; s_port:\"46548\"; service:\"53\"; service_id:\"domain-udp\"; src:\"172.22.1.21\"]",
                new("172.22.1.21", "172.19.1.20", 46548, 53, EventProtocol.Udp, EventAction.Allow)
            },
            // TCP Drop (Stealth Rule), sourced from a real relay capture (RawData)
            {
                config,
                "<134>1 2026-09-14T09:08:56Z flscpmgmtaz001 CheckPoint 11918 - [action:\"Drop\"; ifdir:\"inbound\"; ifname:\"eth0\"; origin:\"172.21.12.5\"; dst:\"172.21.12.5\"; inzone:\"External\"; rule_action:\"Drop\"; rule_name:\"Stealth Rule\"; outzone:\"Local\"; proto:\"6\"; s_port:\"25019\"; service:\"21\"; service_id:\"ftp\"; src:\"5.39.222.138\"]",
                new("5.39.222.138", "172.21.12.5", 25019, 21, EventProtocol.Tcp, EventAction.Drop)
            },
            // ICMP Accept: no s_port/service keys present
            {
                config,
                "<134>1 2026-09-14T09:09:00Z flscpmgmtaz001 CheckPoint 11918 - [action:\"Accept\"; ifdir:\"inbound\"; dst:\"172.19.1.20\"; icmp:\"Echo Request\"; icmp_code:\"0\"; icmp_type:\"8\"; rule_action:\"Accept\"; rule_name:\"Allow NC2 Subnets to Azure Domain Controllers\"; proto:\"1\"; service_id:\"icmp-proto\"; src:\"172.27.6.31\"]",
                new("172.27.6.31", "172.19.1.20", null, null, EventProtocol.Icmp, EventAction.Allow)
            },
            // Application Control log with duration/bytes, and only rule_action present as an actionable key when action differs
            {
                config,
                "<134>1 2026-09-14T07:08:19Z flscpmgmtaz001 CheckPoint 11918 - [action:\"Redirect\"; dst:\"52.123.242.85\"; duration:\"7260\"; rule_action:\"Inline\"; rule_action:\"Redirect\"; rule_name:\"Internet Access\"; proto:\"6\"; service:\"443\"; src:\"172.23.6.13\"; bytes:\"307065\"]",
                new("172.23.6.13", "52.123.242.85", null, 443, EventProtocol.Tcp, EventAction.Unknown, TimeSpan.FromSeconds(7260), 307065)
            },
        };
    }
}
