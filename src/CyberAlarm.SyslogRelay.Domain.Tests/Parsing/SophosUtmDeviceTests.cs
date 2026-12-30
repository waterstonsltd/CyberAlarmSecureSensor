using System.Text.Json;
using CyberAlarm.SyslogRelay.Common.EventBundler.Models;
using CyberAlarm.SyslogRelay.Common.Models;
using CyberAlarm.SyslogRelay.Domain.DeviceIdentification;
using CyberAlarm.SyslogRelay.Domain.Parsing;
using CyberAlarm.SyslogRelay.Domain.Tests.Builders;
using CyberAlarm.SyslogRelay.Domain.Upload.Services;
using CyberAlarm.SyslogRelay.Tests.Common;

namespace CyberAlarm.SyslogRelay.Domain.Tests.Parsing;

/// <summary>Sophos UTM names its firewall in a header whose timestamp (<c>yyyy:MM:dd-HH:mm:ss</c>) the generic header rule does not read.</summary>
public sealed class SophosUtmDeviceTests
{
    private const string Config =
        """
        "useRegex": true, "sourceIpKeys": ["srcip"], "destinationIpKeys": ["dstip"],
        "sourcePortKeys": ["srcport"], "destinationPortKeys": ["dstport"],
        "protocolKeys": ["proto"], "actionKeys": ["action"], "allowActionValues": ["accept"]
        """;

    private const string Fields = """ulogd[1234]: id="2001" severity="info" sys="SecureNet" sub="packetfilter" name="Packet accepted" action="accept" srcip="198.51.100.5" dstip="203.0.113.5" proto="6" srcport="51000" dstport="443" """;

    private static string Line(string host) => $"<6>2026:12:17-10:00:00 {host} {Fields}";

    private static DeviceIdentity? Read(string line)
    {
        var parser = new KeyValueParser();
        Assert.True(((IParser)parser).Initialise(JsonSerializer.Deserialize<object>("{" + Config + "}")!).IsSuccess);
        parser.Parse(line, out var device);
        return device;
    }

    [Fact]
    public void The_host_after_the_timestamp_is_the_device_lower_cased()
    {
        Assert.Equal(new DeviceIdentity("fw-example", DeviceIdSource.SyslogHeader), Read(Line("FW-Example")));
    }

    [Fact]
    public void An_unparsable_line_still_reports_the_host()
    {
        Assert.Equal("fw-example", SophosUtmHeader.FindDevice("<6>2026:12:17-10:00:00 fw-example ulogd[1]: nothing useful")?.DeviceId);
    }

    [Theory]
    [InlineData("<6>ulogd[1]: id=\"2001\" sys=\"SecureNet\"")]
    [InlineData("<6>Dec 17 10:00:00 fw-example ulogd[1]: id=\"2001\"")]
    [InlineData("")]
    public void No_sophos_timestamp_means_no_device(string line)
    {
        Assert.Null(SophosUtmHeader.FindDevice(line));
    }

    [Theory]
    [InlineData("localhost")]
    [InlineData("192.0.2.1")]
    [InlineData("bad/host")]
    [InlineData("-")]
    public void A_generic_or_unusable_host_falls_back_to_the_sender_address(string host)
    {
        var log = Line(host);
        var identity = DeviceIdentityResolver.Resolve(SyslogEvent.Create(IngestionMethod.Udp, "192.0.2.1", log), Read(log), false);

        Assert.Equal(new DeviceIdentity("192.0.2.1", DeviceIdSource.SenderAddress), identity);
    }

    [Fact]
    public void A_host_over_255_characters_falls_back_to_the_sender_address()
    {
        var log = Line(new string('a', 256));
        var identity = DeviceIdentityResolver.Resolve(SyslogEvent.Create(IngestionMethod.Udp, "192.0.2.1", log), Read(log), false);

        Assert.Equal(DeviceIdSource.SenderAddress, identity.Source);
    }
}
