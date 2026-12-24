using CyberAlarm.SyslogRelay.Common.Models;
using CyberAlarm.SyslogRelay.Common.Models.ParserConfiguration;
using CyberAlarm.SyslogRelay.Domain.DeviceIdentification;
using CyberAlarm.SyslogRelay.Domain.Parsing;
using CyberAlarm.SyslogRelay.Domain.Parsing.Meraki;
using CyberAlarm.SyslogRelay.Domain.Parsing.PaloAlto;
using CyberAlarm.SyslogRelay.Domain.Parsing.WatchGuard;
using CyberAlarm.SyslogRelay.Domain.Parsing.Zyxel;

namespace CyberAlarm.SyslogRelay.Domain.Tests.DeviceIdentification;

public sealed class DeviceIdentityTests
{
    [Theory]
    [InlineData("<134>Dec 17 10:00:00 example-fw kernel: IN=eth0", "example-fw")]
    [InlineData("Dec  7 10:00:00 example-fw firewall: {}", "example-fw")]
    [InlineData("<13>2026-12-17T10:00:00Z example-fw.example.net  %FTD-6-430003: x", "example-fw.example.net")]
    [InlineData("<13>2026-12-17T10:00:00.123+00:00 example-fw x", "example-fw")]
    [InlineData("<134>1 2026-12-17T10:00:00+00:00 example-fw filterlog 123 - - x", "example-fw")]
    [InlineData("123 <14>1 2026-12-17T10:00:00-00:00 EXAMPLE-PA - - - -  1,x", "example-pa")]
    [InlineData("<134>1 1789417250.629504682 EXAMPLE_MX firewall src=x", "example_mx")]
    [InlineData("<134>Dec 17 10:00:00 192.0.2.1 x", "192.0.2.1")]
    public void Syslog_header_host_is_read_from_rfc_3164_and_5424(string line, string expected)
    {
        Assert.True(SyslogHeader.TryGetHost(line, out var host));
        Assert.Equal(expected, host);
    }

    [Theory]
    [InlineData("date=2026-12-17 devname=\"example-fw\" type=\"traffic\"")]
    [InlineData("<134>Dec 17 10:00:00 filterlog[123]: 5,,,x")]
    [InlineData("<134>Dec 17 10:00:00 Example_Router: [FILTER][Pass]")]
    [InlineData("<134>1 2026-12-17T10:00:00Z - app - - x")]
    [InlineData("firewall,info forward: in:ether1 out:ether2")]
    [InlineData("<134>Dec 17 10:00:00 src=192.0.2.1 dst=192.0.2.2 x")]
    [InlineData("<134>Dec 17 10:00:00 id=firewall time=x")]
    [InlineData("<134>Dec 17 10:00:00 1,2026/12/19,x y")]
    [InlineData("<134>Dec 17 10:00:00 CEF:0|Check|x y")]
    [InlineData("")]
    public void Lines_without_a_header_host_have_none(string line)
    {
        Assert.False(SyslogHeader.TryGetHost(line, out _));
    }

    [Fact]
    public void A_host_longer_than_255_characters_is_not_a_host()
    {
        Assert.False(SyslogHeader.TryGetHost($"<134>Dec 17 10:00:00 {new string('a', 256)} x", out _));
        Assert.True(SyslogHeader.TryGetHost($"<134>Dec 17 10:00:00 {new string('a', 255)} x", out _));
    }

    [Fact]
    public void Resolver_prefers_the_parser_device_field()
    {
        var parserDevice = new DeviceIdentity("FGTEXAMPLE0001", DeviceIdSource.DeviceField, "example-fw");

        var device = DeviceIdentityResolver.Resolve(Line("<134>Dec 17 10:00:00 collector x"), parserDevice, useSyslogHostAsDevice: true);

        Assert.Same(parserDevice, device);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("FGT\u001b[31mEXAMPLE")]
    [InlineData("FGT\tEXAMPLE")]
    public void Resolver_ignores_an_unusable_device_field(string deviceId)
    {
        var parserDevice = new DeviceIdentity(deviceId, DeviceIdSource.DeviceField, "example-fw");

        var device = DeviceIdentityResolver.Resolve(Line("<134>Dec 17 10:00:00 example-fw x"), parserDevice, useSyslogHostAsDevice: false);

        Assert.Equal(new DeviceIdentity("example-fw", DeviceIdSource.SyslogHeader), device);
    }

    [Fact]
    public void Resolver_ignores_a_device_field_longer_than_255_characters()
    {
        var tooLong = new DeviceIdentity(new string('A', DeviceIdentityResolver.MaxDeviceIdLength + 1), DeviceIdSource.DeviceField);
        var longest = new DeviceIdentity(new string('A', DeviceIdentityResolver.MaxDeviceIdLength), DeviceIdSource.DeviceField);

        Assert.Equal(DeviceIdSource.SenderAddress, DeviceIdentityResolver.Resolve(Line("date=2026-12-17 srcip=192.0.2.1"), tooLong, useSyslogHostAsDevice: false).Source);
        Assert.Same(longest, DeviceIdentityResolver.Resolve(Line("date=2026-12-17 srcip=192.0.2.1"), longest, useSyslogHostAsDevice: false));
    }

    [Theory]
    [InlineData("")]
    [InlineData("example\u0007fw")]
    public void Resolver_drops_an_unusable_device_name_and_keeps_the_id(string deviceName)
    {
        var parserDevice = new DeviceIdentity("FGTEXAMPLE0001", DeviceIdSource.DeviceField, deviceName);

        var device = DeviceIdentityResolver.Resolve(Line("<134>Dec 17 10:00:00 collector x"), parserDevice, useSyslogHostAsDevice: false);

        Assert.Equal(new DeviceIdentity("FGTEXAMPLE0001", DeviceIdSource.DeviceField), device);
    }

    [Fact]
    public void Resolver_falls_back_to_the_header_host_on_parsed_lines()
    {
        var device = DeviceIdentityResolver.Resolve(Line("<134>Dec 17 10:00:00 example-fw x"), null, useSyslogHostAsDevice: false);

        Assert.Equal(new DeviceIdentity("example-fw", DeviceIdSource.SyslogHeader), device);
    }

    [Theory]
    [InlineData("<134>Dec 17 10:00:00 192.0.2.1 x")]
    [InlineData("<134>Dec 17 10:00:00 localhost x")]
    [InlineData("<13>Dec 17 10:00:00 INFO  uvm-to-192.0.2.5 {}")]
    [InlineData("<13>Dec 17 10:00:00 smoothwall firewall: {}")]
    public void Resolver_skips_a_generic_header_host_unless_the_pattern_trusts_it(string line)
    {
        var fallback = DeviceIdentityResolver.Resolve(Line(line), null, useSyslogHostAsDevice: false);
        var trusted = DeviceIdentityResolver.Resolve(Line(line), null, useSyslogHostAsDevice: true);

        Assert.Equal(new DeviceIdentity("198.51.100.1", DeviceIdSource.SenderAddress), fallback);
        Assert.Equal(DeviceIdSource.SyslogHeader, trusted.Source);
    }

    [Fact]
    public void Resolver_last_resort_is_the_sender_address()
    {
        var device = DeviceIdentityResolver.Resolve(Line("date=2026-12-17 srcip=192.0.2.1"), null, useSyslogHostAsDevice: true);

        Assert.Equal(new DeviceIdentity("198.51.100.1", DeviceIdSource.SenderAddress), device);
    }

    [Fact]
    public void Meraki_parser_reports_the_device_name()
    {
        var device = Parse(
            new MerakiParser(),
            null,
            "<134>1 1789417250.629504682 EXAMPLE_MX firewall src=203.0.113.31 dst=192.0.2.30 protocol=icmp type=8 pattern: 0 icmp");

        Assert.Equal(new DeviceIdentity("EXAMPLE_MX", DeviceIdSource.DeviceField, "EXAMPLE_MX"), device);
    }

    [Fact]
    public void WatchGuard_firebox_parser_reports_the_serial_and_name()
    {
        var device = Parse(
            new WatchGuardFireboxParser(),
            new WatchGuardParserConfig { AllowActionValues = ["Allow"], DenyActionValues = ["Deny"] },
            "<140>Dec 17 10:00:00 example-firebox EXAMPLE0SERIAL1 (2026-12-17T10:00:00) firewall: msg_id=\"3000-0148\" Deny 1-External Firebox 52 tcp 20 64 203.0.113.5 192.0.2.10 51000 22 offset 8 S 1 win 1024");

        Assert.Equal(new DeviceIdentity("EXAMPLE0SERIAL1", DeviceIdSource.DeviceField, "example-firebox"), device);
    }

    [Fact]
    public void WatchGuard_firebox_parser_finds_the_device_on_lines_it_does_not_parse()
    {
        var parser = new WatchGuardFireboxParser();
        parser.Initialise(new WatchGuardParserConfig { AllowActionValues = ["Allow"], DenyActionValues = ["Deny"] });

        var device = parser.FindDevice("<140>Dec 17 10:00:00 example-firebox EXAMPLE0SERIAL1 (2026-12-17T10:00:00) system: not a traffic message");

        Assert.Equal(new DeviceIdentity("EXAMPLE0SERIAL1", DeviceIdSource.DeviceField, "example-firebox"), device);
        Assert.Null(parser.FindDevice("<140>Dec 17 10:00:00 example-firebox system: no serial here"));
    }

    [Fact]
    public void Palo_alto_parser_reports_the_serial()
    {
        var csv = string.Join(',', Enumerable.Range(0, 37).Select(i => i switch
        {
            0 => "1",
            2 => "EXAMPLESERIAL01",
            3 => "TRAFFIC",
            7 => "203.0.113.5",
            8 => "192.0.2.10",
            24 => "51000",
            25 => "443",
            29 => "tcp",
            30 => "allow",
            _ => "0",
        }));

        var device = Parse(new PaloAltoParser(), null, $"<14>1 2026-12-17T10:00:00+00:00 EXAMPLE-PA - - - - {csv}");

        Assert.Equal(new DeviceIdentity("EXAMPLESERIAL01", DeviceIdSource.DeviceField), device);
    }

    [Fact]
    public void Zyxel_parser_reports_the_device_id()
    {
        var device = Parse(
            new ZyxelParser(),
            System.Text.Json.JsonSerializer.Deserialize<object>("{}"),
            "<134>Dec 17 10:00:00 example-usg src=\"203.0.113.5:51000\" dst=\"192.0.2.10:443\" msg=\"Traffic Log\" devID=\"example0dev01\" cat=\"Traffic Log\" protoID=6");

        Assert.Equal(new DeviceIdentity("example0dev01", DeviceIdSource.DeviceField), device);
    }

    [Fact]
    public void Zyxel_parser_finds_the_device_id_on_a_line_that_does_not_parse()
    {
        var parser = new ZyxelParser();
        Assert.True(((IParser)parser).Initialise(System.Text.Json.JsonSerializer.Deserialize<object>("{}")).IsSuccess);
        const string noise = "<134>Dec 17 10:00:00 example-usg msg=\"System Log\" devID=\"example0dev01\" cat=\"System\"";

        Assert.True(parser.Parse(noise).IsFailed);
        Assert.Equal(new DeviceIdentity("example0dev01", DeviceIdSource.DeviceField), parser.FindDevice(noise));
    }

    private static SyslogEvent Line(string raw) => SyslogEvent.Create(IngestionMethod.Udp, "198.51.100.1", raw);

    private static DeviceIdentity? Parse(IDeviceAwareParser parser, object? config, string line)
    {
        Assert.True(((IParser)parser).Initialise(config).IsSuccess);
        var result = parser.Parse(line, out var device);
        Assert.True(result.IsSuccess, string.Join("; ", result.Errors.Select(e => e.Message)));
        return device;
    }
}
