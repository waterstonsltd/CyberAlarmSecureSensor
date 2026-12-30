using CyberAlarm.SyslogRelay.Common.Models;
using CyberAlarm.SyslogRelay.Domain.Direction;
using CyberAlarm.SyslogRelay.Domain.Extensions;
using CyberAlarm.SyslogRelay.Domain.Parsing.Cisco;

namespace CyberAlarm.SyslogRelay.Domain.Tests.Parsing;

public sealed class CiscoAsaParserTests
{
    private readonly CiscoAsaParser _unitUnderTest = new ();

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void Parse_should_throw_when_log_is_empty(string? log)
    {
        // Act & Assert
        Assert.ThrowsAny<ArgumentException>(() => _unitUnderTest.Parse(log!));
    }

    [Fact]
    public void Parse_should_fail_when_log_has_incorrect_format()
    {
        // Act
        var result = _unitUnderTest.Parse(Guid.NewGuid().ToString());

        // Assert
        Assert.True(result.IsFailed);
        Assert.Equal("Log format is invalid.", result.ErrorMessage);
    }

    [Theory]
    [InlineData("%ASA-0-000000: x")]
    [InlineData("%ASA-0-106001: x")]
    public void Parse_should_fail_when_log_cannot_be_parsed(string log)
    {
        // Act
        var result = _unitUnderTest.Parse(log);

        // Assert
        Assert.True(result.IsFailed);
        Assert.Equal("Failed to parse event.", result.ErrorMessage);
    }

    [Theory]
    [MemberData(nameof(TestLogs), MemberType = typeof(CiscoAsaParserTests))]
    public void Parse_should_succeed_when_log_has_correct_format(string log, ParseResult parseResult)
    {
        // Act
        var result = _unitUnderTest.Parse(log);

        // Assert
        Assert.True(result.IsSuccess);
        Assert.Equal(parseResult, result.Value);
    }

    [Theory]
    [InlineData("%ASA-6-302013: Built inbound TCP connection 1 for outside:192.0.2.1/443 (192.0.2.1/443) to inside:10.0.1.50/40000 (10.0.1.50/40000)", EventDirection.Inbound)]
    [InlineData("%ASA-6-302015: Built outbound UDP connection 1 for outside:198.51.100.1/53 (198.51.100.1/53) to inside:10.0.1.50/40000 (203.0.113.7/40000)", EventDirection.Outbound)]
    [InlineData("%ASA-6-302014: Teardown TCP connection 1 for outside:192.0.2.1/443 to inside:10.0.1.50/40000 duration 0:00:01 bytes 10 TCP FINs", null)]
    [InlineData("%ASA-6-302016: Teardown UDP connection 1 for outside:192.0.2.1/53 to inside:10.0.1.50/40000 duration 0:00:01 bytes 10", null)]
    [InlineData("%ASA-0-106023: Deny tcp src outside:192.0.2.1/1234 dst inside:10.0.1.50/4321 by access-group \"outside_access_in\" [0x2c1c6a65, 0x0]", null)]
    public void Parse_should_state_direction_only_on_built_messages(string log, EventDirection? expectedDirection)
    {
        // Act
        var result = _unitUnderTest.Parse(log);

        // Assert
        Assert.True(result.IsSuccess);
        Assert.Equal(expectedDirection, result.Value.Direction);
        Assert.Equal(expectedDirection is null ? null : DirectionSource.Stated, result.Value.DirectionSource);
    }

    [Fact]
    public void Parse_should_keep_the_initiator_as_source_when_built_outbound_is_swapped()
    {
        // Act
        var result = _unitUnderTest.Parse("%ASA-6-302013: Built outbound TCP connection 1 for outside:198.51.100.1/443 (198.51.100.1/443) to inside:10.0.1.50/40000 (203.0.113.7/40000)");

        // Assert
        Assert.Equal("10.0.1.50", result.Value.SourceIp);
        Assert.Equal("198.51.100.1", result.Value.DestinationIp);
        Assert.Equal(EventDirection.Outbound, result.Value.Direction);
    }

    [Fact]
    public void Built_inbound_from_a_well_known_port_to_a_high_port_is_not_a_reply()
    {
        // Arrange
        var parsed = _unitUnderTest.Parse("%ASA-6-302013: Built inbound TCP connection 1 for outside:192.0.2.1/443 (192.0.2.1/443) to inside:10.0.1.50/40000 (10.0.1.50/40000)").Value;
        var decision = new DirectionDecision(parsed.Direction!.Value, parsed.DirectionSource!.Value, 1);

        // Act & Assert
        Assert.Equal(EventDirection.Inbound, decision.Direction);
        Assert.Null(ReplyDetector.Detect(parsed, decision));
    }

    public static TheoryData<string, ParseResult> TestLogs =>
        new()
        {
            {
                "%ASA-0-106001: Inbound TCP connection denied from 192.0.2.1/1234 to 10.0.1.50/4321 x",
                new("192.0.2.1", "10.0.1.50", 1234, 4321, EventProtocol.Tcp, EventAction.Deny)
            },
            {
                "%FWSM-0-106001: Inbound TCP connection denied from 192.0.2.1/1234 to 10.0.1.50/4321 x",
                new("192.0.2.1", "10.0.1.50", 1234, 4321, EventProtocol.Tcp, EventAction.Deny)
            },
            {
                "%ASA-6-302013: Built inbound TCP connection 123 for outside:192.0.2.1/12345 (192.0.2.1/12345) to NP Identity Iface:10.0.1.50/443 (10.0.1.50/443)",
                new("192.0.2.1", "10.0.1.50", 12345, 443, EventProtocol.Tcp, EventAction.Allow) { Direction = EventDirection.Inbound, DirectionSource = DirectionSource.Stated }
            },
            {
                "%PIX-0-106001: Inbound TCP connection denied from 192.0.2.1/1234 to 10.0.1.50/4321 x",
                new("192.0.2.1", "10.0.1.50", 1234, 4321, EventProtocol.Tcp, EventAction.Deny)
            },
            {
                "%ASA-0-106006: Deny inbound UDP from 192.0.2.1/1234 to 10.0.1.50/4321 x",
                new("192.0.2.1", "10.0.1.50", 1234, 4321, EventProtocol.Udp, EventAction.Deny)
            },
            {
                "%ASA-0-106007: Deny inbound UDP from outside:192.0.2.1/1234 to inside:10.0.1.50/4321 x",
                new("192.0.2.1", "10.0.1.50", 1234, 4321, EventProtocol.Udp, EventAction.Deny)
            },
            {
                "%ASA-0-106014: Deny inbound icmp src outside:192.0.2.1 dst inside:10.0.1.50 x",
                new("192.0.2.1", "10.0.1.50", null, null, EventProtocol.Icmp, EventAction.Deny)
            },
            {
                "%ASA-0-106015: Deny TCP (no connection) from 192.0.2.1/1234 to 10.0.1.50/4321 x",
                new("192.0.2.1", "10.0.1.50", 1234, 4321, EventProtocol.Tcp, EventAction.Deny)
            },
            {
                "%ASA-0-106018: ICMP packet from outside:192.0.2.1 to inside:10.0.1.50 x",
                new("192.0.2.1", "10.0.1.50", null, null, EventProtocol.Icmp, EventAction.Deny)
            },
            {
                "%ASA-0-106020: Deny IP from 192.0.2.1 to 10.0.1.50, x",
                new("192.0.2.1", "10.0.1.50", null, null, EventProtocol.Tcp, EventAction.Deny)
            },
            {
                "%ASA-0-106021: Deny protocol 1 reverse path check from 192.0.2.1 to 10.0.1.50 x",
                new("192.0.2.1", "10.0.1.50", null, null, EventProtocol.Icmp, EventAction.Deny)
            },
            {
                "%ASA-0-106021: Deny protocol 6 reverse path check from 192.0.2.1 to 10.0.1.50 x",
                new("192.0.2.1", "10.0.1.50", null, null, EventProtocol.Tcp, EventAction.Deny)
            },
            {
                "%ASA-0-106021: Deny protocol 17 reverse path check from 192.0.2.1 to 10.0.1.50 x",
                new("192.0.2.1", "10.0.1.50", null, null, EventProtocol.Udp, EventAction.Deny)
            },
            {
                "%ASA-0-106100: access-list outside_in permitted tcp outside/192.0.2.1(1234) -> inside/10.0.1.50(4321) x",
                new("192.0.2.1", "10.0.1.50", 1234, 4321, EventProtocol.Tcp, EventAction.Allow)
            },
            {
                "%ASA-0-302013: Built inbound TCP connection 3124260595 for outside:192.0.2.1/1234 (192.0.2.1/1234) to inside:10.0.1.50/4321 (10.0.1.50/443)",
                new("192.0.2.1", "10.0.1.50", 1234, 4321, EventProtocol.Tcp, EventAction.Allow) { Direction = EventDirection.Inbound, DirectionSource = DirectionSource.Stated }
            },
            {
                "%ASA-0-302014: Teardown TCP connection 1861717444 for outside:192.0.2.1/1234 to FrontDMZ:10.0.1.50/4321 x",
                new("10.0.1.50", "192.0.2.1", 4321, 1234, EventProtocol.Tcp, EventAction.Close)
            },
            {
                "%ASA-0-302015: Built inbound UDP connection 123456 for outside:192.0.2.1/1234 (192.0.2.1/1234) to inside:10.0.1.50/4321 (10.0.1.50/4321)",
                new("192.0.2.1", "10.0.1.50", 1234, 4321, EventProtocol.Udp, EventAction.Allow) { Direction = EventDirection.Inbound, DirectionSource = DirectionSource.Stated }
            },
            {
                "%ASA-6-302015: Built inbound UDP connection 2083311044 for ClientVPNSubnet:10.5.202.109/57836 (10.5.202.109/57836) to inside:172.16.255.200/53 (172.16.255.200/53)",
                new("10.5.202.109", "172.16.255.200", 57836, 53, EventProtocol.Udp, EventAction.Allow) { Direction = EventDirection.Inbound, DirectionSource = DirectionSource.Stated }
            },
            {
                "%ASA-6-302014: Teardown TCP connection 2083310488 for outside:203.0.113.32/443 to inside:172.16.255.243/58724 duration 0:01:07 bytes 12051 TCP Reset-O from outside",
                new("172.16.255.243", "203.0.113.32", 58724, 443, EventProtocol.Tcp, EventAction.Reset, TimeSpan.FromSeconds(67), 12051)
            },
            {
                "%ASA-6-302014: Teardown TCP connection 2083297914 for outside:203.0.113.33/443 to inside:172.16.255.176/54255 duration 0:12:02 bytes 10181 FIN Timeout from outside",
                new("172.16.255.176", "203.0.113.33", 54255, 443, EventProtocol.Tcp, EventAction.Timeout, new TimeSpan(0, 12, 2), 10181)
            },
            {
                "%ASA-6-302014: Teardown TCP connection 2083274651 for outside:203.0.113.35/443 to inside:172.16.255.31/60270 duration 1:01:09 bytes 8860 Connection timeout",
                new("172.16.255.31", "203.0.113.35", 60270, 443, EventProtocol.Tcp, EventAction.Timeout, new TimeSpan(1, 1, 9), 8860)
            },
            {
                "%ASA-0-302013: Built outbound TCP connection 2083285076 for outside:203.0.113.36/443 (203.0.113.36/443) to inside:172.16.255.194/61156 (203.0.113.37/61156)",
                new("172.16.255.194", "203.0.113.36", 61156, 443, EventProtocol.Tcp, EventAction.Allow) { Direction = EventDirection.Outbound, DirectionSource = DirectionSource.Stated }
            },
            {
                "%ASA-0-302015: Built outbound UDP connection 2083285079 for outside:1.1.1.1/53 (1.1.1.1/53) to inside:172.16.255.200/65383 (203.0.113.37/65383)",
                new("172.16.255.200", "1.1.1.1", 65383, 53, EventProtocol.Udp, EventAction.Allow) { Direction = EventDirection.Outbound, DirectionSource = DirectionSource.Stated }
            },
            {
                "%ASA-0-302016: Teardown UDP connection 1861717608 for outside:192.0.2.1/1234 to inside:10.0.1.50/4321 duration 0:00:00 bytes 173",
                new("10.0.1.50", "192.0.2.1", 4321, 1234, EventProtocol.Udp, EventAction.Timeout, TimeSpan.Zero, 173)
            },
            {
                "%ASA-0-106023: Deny tcp src outside:192.0.2.1/1234 dst inside:10.0.1.50/4321 by access-group \"outside_access_in\" [0x2c1c6a65, 0x0]",
                new("192.0.2.1", "10.0.1.50", 1234, 4321, EventProtocol.Tcp, EventAction.Deny)
            },
            {
                "%ASA-4-106023: Deny icmp src outside:192.0.2.100 dst inside:172.16.255.212 (type 11, code 0) by access-group \"outside_access_in\" [0x2c1c6a65, 0x0]",
                new("192.0.2.100", "172.16.255.212", null, null, EventProtocol.Icmp, EventAction.Deny)
            },
            {
                "%ASA-4-106023: Deny protocol 47 src outside:203.0.113.38 dst FrontDMZ:192.168.21.121 by access-group \"outside_access_in\" [0x2c1c6a65, 0x0]",
                new("203.0.113.38", "192.168.21.121", null, null, EventProtocol.Gre, EventAction.Deny)
            },
            {
                "%ASA-4-106023: Deny protocol 103 src outside:203.0.113.38 dst FrontDMZ:192.168.21.121 by access-group \"outside_access_in\" [0x2c1c6a65, 0x0]",
                new("203.0.113.38", "192.168.21.121", null, null, EventProtocol.Pim, EventAction.Deny)
            },
            {
                "%ASA-0-313001: Deny icmp src outside:192.0.2.1 dst inside:10.0.1.50 x",
                new("192.0.2.1", "10.0.1.50", null, null, EventProtocol.Icmp, EventAction.Deny)
            },
            {
                "%ASA-3-313001: Denied ICMP type=3, code=3 from 192.0.2.101 on interface outside",
                new("192.0.2.101", null, null, null, EventProtocol.Icmp, EventAction.Deny)
            },
            {
                "<163>: %ASA-3-313001: Denied ICMP type=3, code=3 from 192.0.2.101 on interface outside",
                new("192.0.2.101", null, null, null, EventProtocol.Icmp, EventAction.Deny)
            },
            {
                "%ASA-0-303002: Teardown TCP connection 1861717444 for outside:192.0.2.1/1234 to FrontDMZ:10.0.1.50/4321 x",
                new("10.0.1.50", "192.0.2.1", 4321, 1234, EventProtocol.Tcp, EventAction.Close)
            },
            {
                "%ASA-6-302014: Teardown TCP connection 2083285066 for outside:203.0.113.39/443 to inside:172.16.255.212/52870 duration 0:00:00 bytes 10058 TCP FINs from inside",
                new("172.16.255.212", "203.0.113.39", 52870, 443, EventProtocol.Tcp, EventAction.Close, TimeSpan.Zero, 10058)
            },
            {
                "%ASA-6-302014: Teardown TCP connection 2083285085 for outside:203.0.113.40/8264 to FrontDMZ:192.168.21.105/5061 duration 0:00:00 bytes 0 TCP Reset-I from FrontDMZ",
                new("203.0.113.40", "192.168.21.105", 8264, 5061, EventProtocol.Tcp, EventAction.Reset, TimeSpan.Zero, 0)
            },
            {
                "%ASA-6-302014: Teardown TCP connection 123456789 for outside:203.0.113.10/443 to inside:10.0.1.50/41234 duration 0:05:00 bytes 4096 TCP timeout",
                new("10.0.1.50", "203.0.113.10", 41234, 443, EventProtocol.Tcp, EventAction.Timeout, TimeSpan.FromMinutes(5), 4096)
            },
            {
                "%ASA-6-302016: Teardown UDP connection 2083341754 for outside:1.1.1.1/53 to inside:172.16.255.201/61947 duration 0:00:00 bytes 189",
                new("172.16.255.201", "1.1.1.1", 61947, 53, EventProtocol.Udp, EventAction.Timeout, TimeSpan.Zero, 189)
            },
            {
                "%ASA-6-302014: Teardown TCP connection 2083341229 for inside:172.16.255.31/64922 to ClientVPNSubnet:10.5.202.11/49727 duration 0:00:56 bytes 10272 TCP FINs from inside",
                new("172.16.255.31", "10.5.202.11", 64922, 49727, EventProtocol.Tcp, EventAction.Close, TimeSpan.FromSeconds(56), 10272)
            },
            {
                "%ASA-6-302014: Teardown TCP connection 123456789 for outside:192.0.2.1/443 to inside:10.0.1.50/52100 duration 0:00:01 bytes 0 TCP segment out of order",
                new("10.0.1.50", "192.0.2.1", 52100, 443, EventProtocol.Tcp, EventAction.Reset, TimeSpan.FromSeconds(1), 0)
            },
            {
                "%ASA-6-302014: Teardown TCP connection 123456789 for outside:192.0.2.1/443 to inside:10.0.1.50/52100 duration 0:00:00 bytes 0 TCP Invalid SYN from outside",
                new("10.0.1.50", "192.0.2.1", 52100, 443, EventProtocol.Tcp, EventAction.Reset, TimeSpan.Zero, 0)
            },
            {
                "%ASA-6-302014: Teardown TCP connection 123456789 for outside:192.0.2.1/443 to inside:10.0.1.50/52100 duration 0:00:00 bytes 0 SYN Limit",
                new("10.0.1.50", "192.0.2.1", 52100, 443, EventProtocol.Tcp, EventAction.Drop, TimeSpan.Zero, 0)
            },
            {
                "%ASA-6-302014: Teardown TCP connection 123456789 for outside:192.0.2.1/443 to inside:10.0.1.50/52100 duration 0:00:30 bytes 0 No data",
                new("10.0.1.50", "192.0.2.1", 52100, 443, EventProtocol.Tcp, EventAction.Timeout, TimeSpan.FromSeconds(30), 0)
            },
            {
                "%ASA-0-400000: IDS:2001 TCP connection from outside:192.0.2.1/1234 to inside:10.0.1.50/4321",
                new("192.0.2.1", "10.0.1.50", 1234, 4321, EventProtocol.Tcp, EventAction.Deny)
            },
            {
                "%ASA-0-419001: Embryonic limit exceeded nconns 100 for outside:192.0.2.1/1234 to inside:10.0.1.50/4321",
                new("192.0.2.1", "10.0.1.50", 1234, 4321, EventProtocol.Tcp, EventAction.Drop)
            },
            {
                "%ASA-0-419002: Dropping TCP embryonic connection from outside:192.0.2.1/1234 to inside:10.0.1.50/4321",
                new("192.0.2.1", "10.0.1.50", 1234, 4321, EventProtocol.Tcp, EventAction.Drop)
            },
            {
                "%ASA-0-733101: [x] Host 192.0.2.1 is attacking x",
                new("192.0.2.1", null, null, null, EventProtocol.Unknown, EventAction.Unknown)
            },
            {
                "%ASA-0-733102: [x] Shunning host 192.0.2.1 x",
                new("192.0.2.1", null, null, null, EventProtocol.Unknown, EventAction.Unknown)
            },
            {
                "%ASA-0-733201: [x] Host 192.0.2.1 is attacking with remote access x",
                new("192.0.2.1", null, null, null, EventProtocol.Unknown, EventAction.Unknown)
            },
            {
                "%ASA-2-106016: Deny IP spoof from (192.0.2.1) to 10.0.1.50 on interface outside",
                new("192.0.2.1", "10.0.1.50", null, null, EventProtocol.Unknown, EventAction.Drop)
            },
            {
                "%ASA-1-106017: Deny IP due to Land Attack from 192.0.2.1 to 192.0.2.1",
                new("192.0.2.1", "192.0.2.1", null, null, EventProtocol.Unknown, EventAction.Drop)
            },
            {
                "%ASA-6-302020: Built inbound ICMP connection for faddr 192.0.2.1/8(0) gaddr 10.0.1.50/8(0) laddr 10.0.1.50/8(0)",
                new("192.0.2.1", "10.0.1.50", null, null, EventProtocol.Icmp, EventAction.Allow)
            },
            {
                "%ASA-6-302020: Built outbound ICMP connection for faddr 192.0.2.1/0(0) gaddr 10.0.1.50/0(0) laddr 10.0.1.50/0(0)",
                new("192.0.2.1", "10.0.1.50", null, null, EventProtocol.Icmp, EventAction.Allow)
            },
            {
                "%ASA-6-302021: Teardown ICMP connection for faddr 192.0.2.1/8(0) gaddr 10.0.1.50/8(0) laddr 10.0.1.50/8(0) duration 0:00:02 bytes 56",
                new("192.0.2.1", "10.0.1.50", null, null, EventProtocol.Icmp, EventAction.Timeout, TimeSpan.FromSeconds(2), 56)
            },
            {
                "%ASA-6-302021: Teardown ICMP connection for faddr 192.0.2.1/0(0) gaddr 10.0.1.50/0(0) laddr 10.0.1.50/0(0) duration 0:00:00 bytes 0",
                new("192.0.2.1", "10.0.1.50", null, null, EventProtocol.Icmp, EventAction.Timeout, TimeSpan.Zero, 0)
            },
            {
                "%ASA-3-313004: Denied ICMP type=3, error message from 192.0.2.1 on interface outside, to 10.0.1.50",
                new("192.0.2.1", "10.0.1.50", null, null, EventProtocol.Icmp, EventAction.Deny)
            },
            {
                "%ASA-3-313004: Denied ICMP type=11, error message from 192.0.2.1 on interface outside",
                new("192.0.2.1", null, null, null, EventProtocol.Icmp, EventAction.Deny)
            },
            {
                "%ASA-3-710001: TCP access denied by ACL from 192.0.2.1/1234 to outside:10.0.1.50/22",
                new("192.0.2.1", "10.0.1.50", 1234, 22, EventProtocol.Tcp, EventAction.Deny)
            },
            {
                "%ASA-6-710002: TCP access permitted from 192.0.2.1/1234 to outside:10.0.1.50/22",
                new("192.0.2.1", "10.0.1.50", 1234, 22, EventProtocol.Tcp, EventAction.Allow)
            },
            {
                "%ASA-3-710003: TCP access denied by ACL from 192.0.2.1/1234 to outside:10.0.1.50/443",
                new("192.0.2.1", "10.0.1.50", 1234, 443, EventProtocol.Tcp, EventAction.Deny)
            },
            {
                "%ASA-3-710003: UDP access denied by ACL from 192.0.2.1/1234 to outside:10.0.1.50/53",
                new("192.0.2.1", "10.0.1.50", 1234, 53, EventProtocol.Udp, EventAction.Deny)
            },
            {
                "%ASA-3-710005: TCP request discarded from 192.0.2.1/1234 to outside:10.0.1.50/22",
                new("192.0.2.1", "10.0.1.50", 1234, 22, EventProtocol.Tcp, EventAction.Drop)
            },
            {
                "%ASA-3-710005: UDP request discarded from 192.0.2.1/1234 to outside:10.0.1.50/161",
                new("192.0.2.1", "10.0.1.50", 1234, 161, EventProtocol.Udp, EventAction.Drop)
            },
            // IPv6 — plain unbracketed ICMP faddr/laddr (302020/302021)
            {
                "%ASA-6-302020: Built inbound ICMP connection for faddr fe80::84d9:75ff:feac:9505/0 gaddr fe80::200:1ff:fe00:1/0 laddr fe80::200:1ff:fe00:1/0 type 135 code 0",
                new("fe80::84d9:75ff:feac:9505", "fe80::200:1ff:fe00:1", null, null, EventProtocol.Icmp, EventAction.Allow)
            },
            {
                "%ASA-6-302021: Teardown ICMP connection for faddr fe80::84d9:75ff:feac:9505/0 gaddr fe80::200:1ff:fe00:1/0 laddr fe80::200:1ff:fe00:1/0 type 135 code 0",
                new("fe80::84d9:75ff:feac:9505", "fe80::200:1ff:fe00:1", null, null, EventProtocol.Icmp, EventAction.Timeout)
            },
            // IPv6 — bracketed TCP (302013 built inbound)
            {
                "%ASA-6-302013: Built inbound TCP connection 123 for outside:[2001:db8::1]/12345 ([2001:db8::1]/12345) to inside:[2001:db8::2]/443 ([2001:db8::2]/443)",
                new("2001:db8::1", "2001:db8::2", 12345, 443, EventProtocol.Tcp, EventAction.Allow) { Direction = EventDirection.Inbound, DirectionSource = DirectionSource.Stated }
            },
            // IPv6 — bracketed UDP teardown (302016, first_iface=outside, src_port<dst_port → swap)
            {
                "%ASA-6-302016: Teardown UDP connection 999 for outside:[2001:db8::1]/53 to inside:[2001:db8::2]/12345 duration 0:00:00 bytes 72",
                new("2001:db8::2", "2001:db8::1", 12345, 53, EventProtocol.Udp, EventAction.Timeout, TimeSpan.Zero, 72)
            },
            // IPv6 — 106023 deny with bracketed addresses
            {
                "%ASA-4-106023: Deny tcp src outside:[2001:db8::1]/1234 dst inside:[2001:db8::2]/443 by access-group \"outside_access_in\" [0x0, 0x0]",
                new("2001:db8::1", "2001:db8::2", 1234, 443, EventProtocol.Tcp, EventAction.Deny)
            },
        };
}
