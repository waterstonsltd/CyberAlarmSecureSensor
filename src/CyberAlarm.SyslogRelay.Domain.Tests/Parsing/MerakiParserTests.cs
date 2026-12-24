using System.Text;
using CyberAlarm.SyslogRelay.Common.Models;
using CyberAlarm.SyslogRelay.Domain.DeviceIdentification;
using CyberAlarm.SyslogRelay.Domain.Extensions;
using CyberAlarm.SyslogRelay.Domain.Parsing.Meraki;
using CyberAlarm.SyslogRelay.Domain.Upload.Services;

namespace CyberAlarm.SyslogRelay.Domain.Tests.Parsing;

public sealed class MerakiParserTests
{
    private readonly MerakiParser _unitUnderTest = new();

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void Parse_should_throw_when_log_is_empty(string? log)
    {
        Assert.ThrowsAny<ArgumentException>(() => _unitUnderTest.Parse(log!));
    }

    [Fact]
    public void Parse_should_fail_when_log_does_not_match_format()
    {
        var result = _unitUnderTest.Parse(Guid.NewGuid().ToString());

        Assert.True(result.IsFailed);
        Assert.Equal("Log format is invalid.", result.ErrorMessage);
    }

    [Theory]
    [MemberData(nameof(TestLogs), MemberType = typeof(MerakiParserTests))]
    public void Parse_should_succeed_for_valid_meraki_logs(string log, ParseResult expected)
    {
        var result = _unitUnderTest.Parse(log);

        Assert.True(result.IsSuccess);
        Assert.Equal(expected with { IsConnectionStart = true }, result.Value with { TranslatedSourceIp = null });
    }

    [Fact]
    public void Parse_should_set_the_device_name_to_the_device_id()
    {
        var result = _unitUnderTest.Parse("1796045932.677476159 example_mx_01 flows src=198.51.100.10 dst=10.12.16.2 protocol=tcp sport=443 dport=58545 pattern: allow all", out var device);

        Assert.True(result.IsSuccess);
        Assert.Equal(new DeviceIdentity("example_mx_01", DeviceIdSource.DeviceField, "example_mx_01"), device);
    }

    [Theory]
    [InlineData("1796045932.677476159 example_mx_01 security_event src=198.51.100.10 dst=10.12.16.2")]
    [InlineData("1796045932.677476159 example_mx_01 firewall nothing-useful")]
    public void Parse_should_report_the_device_for_ignored_and_unparsable_lines(string log)
    {
        var result = _unitUnderTest.Parse(log, out var device);

        Assert.True(result.IsFailed);
        Assert.Equal(new DeviceIdentity("example_mx_01", DeviceIdSource.DeviceField, "example_mx_01"), device);
    }

    [Theory]
    [InlineData("1796045932.677476159 example_mx_01 flows src=198.51.100.10 dst=10.12.16.2 protocol=tcp")]
    [InlineData("<134>1 1796045932.677476159 example_mx_01 ip_flow_end src=198.51.100.10 dst=10.12.16.2 protocol=udp")]
    [InlineData("1796045932.677476159 example_mx_01 security_event src=198.51.100.10 dst=10.12.16.2")]
    [InlineData("1796045932.677476159 example_mx_01 firewall nothing-useful")]
    public void FindDevice_should_return_the_device_for_supported_unsupported_and_incomplete_lines(string log)
    {
        Assert.Equal(new DeviceIdentity("example_mx_01", DeviceIdSource.DeviceField, "example_mx_01"), _unitUnderTest.FindDevice(log));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("no epoch timestamp here")]
    public void FindDevice_should_return_null_when_the_line_is_empty_or_does_not_match(string? log)
    {
        Assert.Null(_unitUnderTest.FindDevice(log!));
    }

    [Fact]
    public void Parse_should_report_no_device_when_the_line_has_no_name()
    {
        var result = _unitUnderTest.Parse("no epoch timestamp here", out var device);

        Assert.True(result.IsFailed);
        Assert.Null(device);
    }

    [Fact]
    public void An_unusable_name_is_dropped_and_identity_falls_back_to_the_sender_address()
    {
        var log = $"1796045932.677476159 {new string('a', 256)} flows src=198.51.100.10 dst=10.12.16.2 protocol=tcp";
        _unitUnderTest.Parse(log, out var device);
        var syslogEvent = SyslogEvent.Create(IngestionMethod.Udp, "192.0.2.1", log);

        var identity = DeviceIdentityResolver.Resolve(syslogEvent, device, _unitUnderTest.UseSyslogHostAsDevice);

        Assert.Equal(new DeviceIdentity("192.0.2.1", DeviceIdSource.SenderAddress), identity);
    }

    [Fact]
    public void The_name_does_not_change_the_device_id_or_upload_folder()
    {
        _unitUnderTest.Parse("1796045932.677476159 example_mx_01 flows src=198.51.100.10 dst=10.12.16.2 protocol=tcp", out var device);

        Assert.Equal("example_mx_01", device!.DeviceId);
        Assert.Equal(SourceGrouper.DeviceHash("example_mx_01"), SourceGrouper.DeviceHash(device.DeviceId));
    }

    [Fact]
    public void Parse_should_capture_translated_source()
    {
        var result = _unitUnderTest.Parse("<134>1 1776961789.089963919 06_I_FIREWALL_001 ip_flow_end src=10.206.2.7 dst=8.8.8.8 protocol=udp sport=47402 dport=53 translated_src_ip=203.0.113.56 translated_port=28969");

        Assert.Equal("203.0.113.56", result.Value.TranslatedSourceIp);
    }

    [Fact]
    public void Parse_should_mark_every_line_as_a_connection_start_so_it_is_never_a_reply()
    {
        var result = _unitUnderTest.Parse("1796045932.677476159 MX95 flows src=198.51.100.10 dst=10.12.16.2 protocol=tcp sport=443 dport=58545 pattern: allow all");

        Assert.True(result.Value.IsConnectionStart);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Parse_should_accept_rfc5424_headers_with_optional_length_prefix(bool includeLengthPrefix)
    {
        var log = "<134>1 2026-11-30T13:38:52+00:00 203.0.113.1 1 - - - 1796045932.677519759 MX95 ip_flow_start src=10.12.16.2 dst=198.51.100.10 protocol=tcp sport=58545 dport=10001";
        if (includeLengthPrefix)
        {
            log = $"{Encoding.UTF8.GetByteCount(log)} {log}";
        }

        var result = _unitUnderTest.Parse(log);

        Assert.True(result.IsSuccess);
        Assert.Equal(new ParseResult("10.12.16.2", "198.51.100.10", 58545, 10001, EventProtocol.Tcp, EventAction.Allow) with { IsConnectionStart = true }, result.Value);
    }

    [Theory]
    [InlineData("\"allow all\"", EventAction.Allow)]
    [InlineData("\"deny all\"", EventAction.Deny)]
    [InlineData("\"0 all\"", EventAction.Allow)]
    [InlineData("\"1 all\"", EventAction.Deny)]
    [InlineData("\"deny\"", EventAction.Deny)]
    [InlineData("allow", EventAction.Allow)]
    [InlineData("\"unrecognised all\"", EventAction.Unknown)]
    public void Parse_should_resolve_key_value_pattern_actions(string pattern, EventAction expectedAction)
    {
        var log = $"1796045932.677476159 MX95 vpn_firewall src=10.12.16.2 dst=10.12.12.13 pattern={pattern} protocol=tcp sport=58545 dport=10001";

        var result = _unitUnderTest.Parse(log);

        Assert.True(result.IsSuccess);
        Assert.Equal(new ParseResult("10.12.16.2", "10.12.12.13", 58545, 10001, EventProtocol.Tcp, expectedAction) with { IsConnectionStart = true }, result.Value);
    }

    [Theory]
    [InlineData("decision=blocked", EventAction.Deny)]
    [InlineData("decision=allowed", EventAction.Allow)]
    [InlineData("decision=BLOCKED", EventAction.Deny)]
    [InlineData("decision=unrecognised", EventAction.Unknown)]
    [InlineData("", EventAction.Unknown)]
    public void Parse_should_resolve_group_policy_firewall_decisions(string decision, EventAction expectedAction)
    {
        var log = $"<134>1 2026-11-30T13:50:19+00:00 203.0.113.1 1 - - - 1796046619.250906613 MX95 gp_firewall src=10.12.12.108 dst=10.12.10.203 protocol=tcp sport=49317 dport=3285 {decision} rule=vlan:12";

        var result = _unitUnderTest.Parse(log);

        Assert.True(result.IsSuccess);
        Assert.Equal(new ParseResult("10.12.12.108", "10.12.10.203", 49317, 3285, EventProtocol.Tcp, expectedAction) with { IsConnectionStart = true }, result.Value);
    }

    public static TheoryData<string, ParseResult> TestLogs =>
        new()
        {
            {
                "<134>1 1776961789.089963919 06_I_FIREWALL_001 ip_flow_end src=10.206.2.7 dst=8.8.8.8 protocol=udp sport=47402 dport=53 translated_src_ip=203.0.113.56 translated_port=28969",
                new("10.206.2.7", "8.8.8.8", 47402, 53, EventProtocol.Udp, EventAction.Allow)
            },
            {
                "<134>1 1776962148.800408125 06_I_FIREWALL_001 ip_flow_end src=203.0.113.57 dst=203.0.113.56 protocol=icmp translated_dst_ip=203.0.113.56",
                new("203.0.113.57", "203.0.113.56", null, null, EventProtocol.Icmp, EventAction.Allow)
            },
            {
                "948077334.886213117 MX60 flows src=203.0.113.58 dst=203.0.113.59 protocol=udp sport=13943 dport=16329 pattern: 1 all",
                new("203.0.113.58", "203.0.113.59", 13943, 16329, EventProtocol.Udp, EventAction.Deny)
            },
            {
                "948136486.721741837 MX60 flows src=192.168.10.254 dst=8.8.8.8 mac=00:00:5e:00:53:06 protocol=udp sport=9562 dport=53 pattern: allow all",
                new("192.168.10.254", "8.8.8.8", 9562, 53, EventProtocol.Udp, EventAction.Allow)
            },
            {
                "<134>1 1776962148.151367883 07_I_FIREWALL_001 firewall src=203.0.113.60 dst=203.0.113.61 protocol=tcp sport=58412 dport=6027 pattern: 1 all",
                new("203.0.113.60", "203.0.113.61", 58412, 6027, EventProtocol.Tcp, EventAction.Deny)
            },
            {
                "<134>1 1776961789.018459260 06_I_FIREWALL_001 vpn_firewall src=10.203.18.230 dst=10.206.10.8 protocol=tcp sport=64806 dport=9264 pattern: allow all",
                new("10.203.18.230", "10.206.10.8", 64806, 9264, EventProtocol.Tcp, EventAction.Allow)
            },
            {
                "948136486.721741837 MX75 cellular_firewall src=192.168.20.10 dst=8.8.4.4 protocol=udp sport=60000 dport=53 pattern: deny all",
                new("192.168.20.10", "8.8.4.4", 60000, 53, EventProtocol.Udp, EventAction.Deny)
            },
            {
                "948136486.721741837 MX95 bridge_anyconnect_client_vpn_firewall src=10.0.0.10 dst=10.0.1.20 protocol=tcp sport=52345 dport=443 pattern: 0 all",
                new("10.0.0.10", "10.0.1.20", 52345, 443, EventProtocol.Tcp, EventAction.Allow)
            },
            {
                "<134>1 1776961795.106109599 10_I_FIREWALL_001 firewall src=fe80::280:91ff:fed1:35fc dst=ff02::1:2 protocol=udp sport=546 dport=547 pattern: 1 all",
                new("fe80::280:91ff:fed1:35fc", "ff02::1:2", 546, 547, EventProtocol.Udp, EventAction.Deny)
            },
            {
                "948136486.721741837 MX75 firewall src=203.0.113.10 dst=198.51.100.20 protocol=icmp pattern: allow all",
                new("203.0.113.10", "198.51.100.20", null, null, EventProtocol.Icmp, EventAction.Allow)
            },
            {
                "948136486.721741837 MX75 firewall src=203.0.113.10 dst=198.51.100.20 protocol=tcp sport=54321 dport=443",
                new("203.0.113.10", "198.51.100.20", 54321, 443, EventProtocol.Tcp, EventAction.Unknown)
            },
            // BSD syslog (RFC 3164) format — syslog server prepends MMM DD HH:MM:SS HOSTNAME before Meraki content
            {
                "<134>May  8 15:35:43 203.0.113.30 1 1778254543.885426267 01_I_FIREWALL_001 ip_flow_start src=10.201.67.246 dst=203.0.113.62 protocol=udp sport=53754 dport=53 translated_src_ip=203.0.113.30 translated_port=53754",
                new("10.201.67.246", "203.0.113.62", 53754, 53, EventProtocol.Udp, EventAction.Allow)
            },
            {
                "<134>May  8 15:35:45 203.0.113.30 1 1778254545.032772221 01_I_FIREWALL_001 ip_flow_end src=10.201.10.22 dst=203.0.113.63 protocol=tcp sport=60055 dport=443 translated_src_ip=203.0.113.30 translated_port=24539",
                new("10.201.10.22", "203.0.113.63", 60055, 443, EventProtocol.Tcp, EventAction.Allow)
            },
            {
                "<134>May  8 15:35:45 203.0.113.30 1 1778254545.032745624 01_I_FIREWALL_001 firewall src=203.0.113.64 dst=203.0.113.30 protocol=icmp type=8 pattern: 0 icmp && (dst 203.0.113.30)",
                new("203.0.113.64", "203.0.113.30", null, null, EventProtocol.Icmp, EventAction.Allow)
            },
            {
                "<134>May  8 15:35:46 203.0.113.30 1 1778254546.941966275 01_I_FIREWALL_001 vpn_firewall src=10.202.19.194 dst=10.201.11.121 protocol=tcp sport=63026 dport=9264 pattern: allow all",
                new("10.202.19.194", "10.201.11.121", 63026, 9264, EventProtocol.Tcp, EventAction.Allow)
            },
        };
}
