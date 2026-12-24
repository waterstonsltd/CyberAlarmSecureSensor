using CyberAlarm.SyslogRelay.Common.Models;
using CyberAlarm.SyslogRelay.Domain.Direction;

namespace CyberAlarm.SyslogRelay.Domain.Tests.Direction;

public sealed class DirectionClassifierTests
{
    private const string Local = "192.168.1.10";
    private const string OtherLocal = "10.0.0.5";
    private const string Public = "203.0.113.10";
    private const string OtherPublic = "198.51.100.20";

    private readonly DirectionClassifier _classifier = new();

    public static TheoryData<string, string> NonRoutablePairs => new()
    {
        { "0.0.0.0", "255.255.255.255" },
        { Public, "224.0.0.251" },
        { Public, "239.255.255.250" },
        { "127.0.0.1", Public },
        { Public, "255.255.255.255" },
        { "::", "ff02::1" },
        { "::1", "2001:db8::1" },
        { "2001:db8::1", "ff05::2" },
    };

    [Theory]
    [MemberData(nameof(NonRoutablePairs))]
    public void Layer_0_non_routable_address_is_local(string source, string destination)
    {
        var decision = _classifier.Classify(Event(source, destination, sourceLocal: false, destinationLocal: false));

        Assert.Equal(new DirectionDecision(EventDirection.Local, DirectionSource.LocalNetwork, 0), decision);
    }

    [Fact]
    public void Layer_0_both_addresses_local_is_local()
    {
        var decision = _classifier.Classify(Event(Local, OtherLocal, sourceLocal: true, destinationLocal: true));

        Assert.Equal(new DirectionDecision(EventDirection.Local, DirectionSource.LocalNetwork, 0), decision);
    }

    [Theory]
    [InlineData(EventDirection.Inbound)]
    [InlineData(EventDirection.Outbound)]
    public void Layer_0_local_to_local_beats_a_stated_direction(EventDirection stated)
    {
        var decision = _classifier.Classify(Event(Local, OtherLocal, sourceLocal: true, destinationLocal: true, stated));

        Assert.Equal(EventDirection.Local, decision.Direction);
        Assert.Equal(DirectionSource.LocalNetwork, decision.Source);
    }

    [Fact]
    public void Layer_0_non_routable_beats_a_stated_direction()
    {
        var decision = _classifier.Classify(Event(Public, "224.0.0.1", sourceLocal: false, destinationLocal: false, EventDirection.Inbound));

        Assert.Equal(EventDirection.Local, decision.Direction);
    }

    [Fact]
    public void Layer_1_stated_outbound_on_public_to_public_is_outbound()
    {
        var decision = _classifier.Classify(Event(Public, OtherPublic, sourceLocal: false, destinationLocal: false, EventDirection.Outbound));

        Assert.Equal(new DirectionDecision(EventDirection.Outbound, DirectionSource.Stated, 1), decision);
    }

    [Fact]
    public void Layer_4_local_to_public_overrides_stated_inbound()
    {
        var decision = _classifier.Classify(Event(Local, Public, sourceLocal: true, destinationLocal: false, EventDirection.Inbound));

        Assert.Equal(new DirectionDecision(EventDirection.Outbound, DirectionSource.AddressTest, 4), decision);
    }

    [Theory]
    [InlineData(Local, Public, true, false, EventDirection.Outbound)]
    [InlineData(Public, Local, false, true, EventDirection.Inbound)]
    [InlineData(Public, Local, false, true, EventDirection.Outbound)]
    [InlineData(Public, OtherPublic, false, false, EventDirection.Inbound)]
    [InlineData(Local, null, true, null, EventDirection.Inbound)]
    [InlineData(Local, Public, true, null, EventDirection.Inbound)]
    [InlineData(Local, Public, null, false, EventDirection.Inbound)]
    public void Layer_1_keeps_other_stated_directions(
        string source, string? destination, bool? sourceLocal, bool? destinationLocal, EventDirection stated)
    {
        var decision = _classifier.Classify(Event(source, destination, sourceLocal, destinationLocal, stated));

        Assert.Equal(new DirectionDecision(stated, DirectionSource.Stated, 1), decision);
    }

    [Fact]
    public void Layer_2_learned_wan_answer_is_used_when_layers_0_and_1_do_not_decide()
    {
        var device = new FirewallKey("sender-a", "FGTEXAMPLE0001");
        var learnedWans = Substitute.For<ILearnedWanDirection>();
        var parseResult = Event(Public, OtherPublic, sourceLocal: false, destinationLocal: false);
        learnedWans.Classify(parseResult, device).Returns(EventDirection.Outbound);

        var decision = new DirectionClassifier(learnedWans).Classify(parseResult, device);

        Assert.Equal(new DirectionDecision(EventDirection.Outbound, DirectionSource.LearnedWan, 2), decision);
    }

    [Fact]
    public void Layer_4_local_to_public_is_outbound()
    {
        var decision = _classifier.Classify(Event(Local, Public, sourceLocal: true, destinationLocal: false));

        Assert.Equal(new DirectionDecision(EventDirection.Outbound, DirectionSource.AddressTest, 4), decision);
    }

    [Fact]
    public void Layer_4_public_to_local_is_inbound()
    {
        var decision = _classifier.Classify(Event(Public, Local, sourceLocal: false, destinationLocal: true));

        Assert.Equal(new DirectionDecision(EventDirection.Inbound, DirectionSource.AddressTest, 4), decision);
    }

    [Fact]
    public void Layer_4_public_to_public_has_no_direction()
    {
        var decision = _classifier.Classify(Event(Public, OtherPublic, sourceLocal: false, destinationLocal: false));

        Assert.Equal(DirectionDecision.Unknown, decision);
        Assert.Null(decision.Direction);
        Assert.Null(decision.Source);
    }

    [Theory]
    [InlineData(Local, true)]
    [InlineData(Public, false)]
    public void No_destination_has_no_direction_as_today(string source, bool sourceLocal)
    {
        var decision = _classifier.Classify(Event(source, null, sourceLocal, destinationLocal: null));

        Assert.Null(decision.Direction);
    }

    [Fact]
    public void A_direction_not_set_by_a_rule_is_not_treated_as_stated()
    {
        var parseResult = Event(Public, OtherPublic, sourceLocal: false, destinationLocal: false) with
        {
            Direction = EventDirection.Inbound,
            DirectionSource = DirectionSource.AddressTest,
        };

        Assert.Null(_classifier.Classify(parseResult).Direction);
    }

    private static ParseResult Event(string source, string? destination, bool? sourceLocal, bool? destinationLocal, EventDirection? stated = null) =>
        new(source, destination, 50000, 443, EventProtocol.Tcp, EventAction.Allow, IsSourceLocal: sourceLocal, IsDestinationLocal: destinationLocal)
        {
            Direction = stated,
            DirectionSource = stated is null ? null : DirectionSource.Stated,
        };
}
