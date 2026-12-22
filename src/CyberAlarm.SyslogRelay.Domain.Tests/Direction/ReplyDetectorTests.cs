using CyberAlarm.SyslogRelay.Common.Models;
using CyberAlarm.SyslogRelay.Domain.Direction;

namespace CyberAlarm.SyslogRelay.Domain.Tests.Direction;

public sealed class ReplyDetectorTests
{
    private static readonly DirectionDecision Inbound = new(EventDirection.Inbound, DirectionSource.AddressTest, 4);

    [Fact]
    public void Port_pattern_does_not_fire_when_the_firewall_stated_the_direction()
    {
        var parseResult = Event(sourcePort: 443, destinationPort: 51000, isConnectionStart: null);

        Assert.Null(ReplyDetector.Detect(parseResult, new DirectionDecision(EventDirection.Inbound, DirectionSource.Stated, 1)));
    }

    [Fact]
    public void Port_pattern_fires_when_a_learned_wan_decided_the_direction()
    {
        var parseResult = Event(sourcePort: 443, destinationPort: 41184, isConnectionStart: null);

        Assert.Equal(ReplyMethod.PortPattern, ReplyDetector.Detect(parseResult, new DirectionDecision(EventDirection.Inbound, DirectionSource.LearnedWan, 2)));
    }

    [Fact]
    public void Tcp_flags_still_mark_a_reply_when_the_direction_was_stated()
    {
        var parseResult = Event(sourcePort: 443, destinationPort: 51000, isConnectionStart: false);

        Assert.Equal(ReplyMethod.TcpFlags, ReplyDetector.Detect(parseResult, new DirectionDecision(EventDirection.Inbound, DirectionSource.Stated, 1)));
    }
    [Fact]
    public void Tcp_flags_showing_a_later_packet_are_a_reply_whatever_the_ports()
    {
        var parseResult = Event(sourcePort: 51000, destinationPort: 22, isConnectionStart: false);

        Assert.Equal(ReplyMethod.TcpFlags, ReplyDetector.Detect(parseResult, Inbound));
    }

    [Fact]
    public void A_connection_start_is_never_a_reply_even_from_a_well_known_port()
    {
        var parseResult = Event(sourcePort: 443, destinationPort: 51000, isConnectionStart: true);

        Assert.Null(ReplyDetector.Detect(parseResult, Inbound));
    }

    [Theory]
    [InlineData(25)]
    [InlineData(53)]
    [InlineData(80)]
    [InlineData(110)]
    [InlineData(123)]
    [InlineData(143)]
    [InlineData(443)]
    [InlineData(465)]
    [InlineData(587)]
    [InlineData(853)]
    [InlineData(993)]
    [InlineData(8080)]
    [InlineData(8443)]
    public void Port_pattern_well_known_source_to_an_ephemeral_port_is_a_reply(int sourcePort)
    {
        var parseResult = Event(sourcePort, destinationPort: ReplyDetector.FirstEphemeralPort, isConnectionStart: null);

        Assert.Equal(ReplyMethod.PortPattern, ReplyDetector.Detect(parseResult, Inbound));
    }

    [Theory]
    [InlineData(443, 1023)]
    [InlineData(443, 443)]
    [InlineData(443, 32767)]
    [InlineData(443, 3389)]
    [InlineData(53, 5900)]
    [InlineData(443, 8443)]
    [InlineData(123, 1433)]
    [InlineData(22, 51000)]
    [InlineData(3389, 51000)]
    public void Port_pattern_does_not_fire_otherwise(int sourcePort, int destinationPort)
    {
        Assert.Null(ReplyDetector.Detect(Event(sourcePort, destinationPort, isConnectionStart: null), Inbound));
    }

    [Fact]
    public void Port_pattern_needs_both_ports()
    {
        Assert.Null(ReplyDetector.Detect(Event(443, null, isConnectionStart: null), Inbound));
        Assert.Null(ReplyDetector.Detect(Event(null, 51000, isConnectionStart: null), Inbound));
    }

    [Theory]
    [InlineData(EventDirection.Outbound)]
    [InlineData(EventDirection.Local)]
    [InlineData(null)]
    public void Only_inbound_events_are_examined(EventDirection? direction)
    {
        Assert.Null(ReplyDetector.Detect(Event(443, 51000, isConnectionStart: false), new DirectionDecision(direction, null, 4)));
    }

    private static ParseResult Event(int? sourcePort, int? destinationPort, bool? isConnectionStart) =>
        new("203.0.113.10", "192.0.2.20", sourcePort, destinationPort, EventProtocol.Tcp, EventAction.Allow, IsConnectionStart: isConnectionStart);
}
