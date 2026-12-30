using CyberAlarm.SyslogRelay.Common.Models;
using CyberAlarm.SyslogRelay.Domain.Parsing.Zyxel;

namespace CyberAlarm.SyslogRelay.Domain.Tests.Parsing;

public sealed class ZyxelParserTests
{
    private readonly ZyxelParser _unitUnderTest = new();

    private static ZyxelParserConfig Config => new()
    {
        AllowActionValues = ["allow"],
        DenyActionValues = ["deny"],
        DropActionValues = ["drop"],
        SentBytesKeys = ["sent"],
        ReceivedBytesKeys = ["rcvd"],
    };

    [Fact]
    public void Parse_should_succeed_for_traffic_log()
    {
        _unitUnderTest.Initialise(Config);

        const string log = "<142>Jan 01 09:00:00 2001 usgflex700h src=\"192.0.2.10:61517\" dst=\"198.51.100.1:19302\" msg=\"Traffic Log\" note=\"\" user=\"unknown\" devID=\"001122334455\" cat=\"Traffic Log\" action=\"\" sourceTranslatedAddress=203.0.113.1 sourceTranslatedPort=61517 suser=unknown sent=62 rcvd=74 dir=ge11:ge2 protoID=17 proto=other mac=00:00:5e:00:53:0b\n";

        var result = _unitUnderTest.Parse(log);

        Assert.True(result.IsSuccess);
        var parsed = result.Value;
        Assert.Equal("192.0.2.10", parsed.SourceIp);
        Assert.Equal(61517, parsed.SourcePort);
        Assert.Equal("198.51.100.1", parsed.DestinationIp);
        Assert.Equal(19302, parsed.DestinationPort);
        Assert.Equal(EventProtocol.Udp, parsed.Protocol);
        Assert.Equal(EventAction.Allow, parsed.Action);
        Assert.Equal(136, parsed.Bytes);
        Assert.Equal("203.0.113.1", parsed.TranslatedSourceIp);
    }

    [Fact]
    public void Parse_should_succeed_for_security_policy_drop()
    {
        _unitUnderTest.Initialise(Config);

        const string log = "<142>Jan 01 09:00:00 2001 usgflex700h src=\"192.0.2.45:36686\" dst=\"192.0.2.1:80\" msg=\"Match default rule DROP\" note=\"ACCESS BLOCK\" user=\"\" devID=\"001122334455\" cat=\"Security Policy Control\" action=\"Drop\"\n";

        var result = _unitUnderTest.Parse(log);

        Assert.True(result.IsSuccess);
        Assert.Equal(EventAction.Drop, result.Value.Action);
        Assert.Equal(80, result.Value.DestinationPort);
        Assert.Equal(EventProtocol.Unknown, result.Value.Protocol);
        Assert.Null(result.Value.Bytes);
    }
}
