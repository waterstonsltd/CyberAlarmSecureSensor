using System.Text.Json;
using CyberAlarm.SyslogRelay.Common.Models;

namespace CyberAlarm.SyslogRelay.Domain.Tests;

public sealed class ParseResultSerialisationTests
{
    private const string TodaysShape =
        """{"SourceIp":"203.0.113.10","DestinationIp":"192.0.2.20","SourcePort":51000,"DestinationPort":443,"Protocol":"Tcp","Action":"Allow","IsSourceLocal":false,"IsDestinationLocal":false}""";

    private static readonly ParseResult Event = new(
        "203.0.113.10", "192.0.2.20", 51000, 443, EventProtocol.Tcp, EventAction.Allow, IsSourceLocal: false, IsDestinationLocal: false);

    public static TheoryData<string> Options => new() { nameof(SerializationOptions.Ndjson), nameof(SerializationOptions.Default) };

    [Theory]
    [MemberData(nameof(Options))]
    public void Direction_fields_are_omitted_when_null_so_the_event_serialises_as_before(string options)
    {
        Assert.Equal(TodaysShape, Serialise(Event, options));
    }

    [Theory]
    [MemberData(nameof(Options))]
    public void Direction_fields_are_written_after_the_existing_fields_when_set(string options)
    {
        var json = Serialise(Event with { Direction = EventDirection.Inbound, DirectionSource = DirectionSource.Stated }, options);

        Assert.Equal(TodaysShape[..^1] + ""","Direction":"Inbound","DirectionSource":"Stated"}""", json);
    }

    [Theory]
    [MemberData(nameof(Options))]
    public void Relay_only_fields_are_never_written(string options)
    {
        var json = Serialise(
            Event with
            {
                IsConnectionStart = false,
                TranslatedSourceIp = "198.51.100.7",
                TranslatedSourcePort = 40000,
            },
            options);

        Assert.Equal(TodaysShape, json);
    }

    [Fact]
    public void Device_fields_survive_between_stages_on_the_parsed_event_but_are_not_uploaded()
    {
        var timestamp = new DateTime(2026, 12, 17, 0, 0, 0, DateTimeKind.Utc);
        var parsedEvent = new ParsedEvent(
            timestamp,
            new EventSource(IngestionMethod.Udp, "192.0.2.1"),
            null,
            "Fortigate",
            Event,
            ValidationStatus.Success,
            "FGTEXAMPLE0001",
            DeviceIdSource.DeviceField,
            "example-fw");

        var persisted = JsonSerializer.Serialize(parsedEvent, SerializationOptions.Ndjson);
        var readBack = JsonSerializer.Deserialize<ParsedEvent>(persisted, SerializationOptions.Ndjson)!;
        var uploaded = JsonSerializer.Serialize(
            new BundleEvent(readBack.Timestamp, null, readBack.PatternName, readBack.ParseResult, null),
            SerializationOptions.Ndjson);

        Assert.Equal(("FGTEXAMPLE0001", DeviceIdSource.DeviceField, "example-fw"), (readBack.DeviceId, readBack.DeviceIdSource, readBack.DeviceName));
        Assert.DoesNotContain("Device", uploaded);
    }

    [Fact]
    public void Parsed_event_without_a_device_serialises_as_before()
    {
        var parsedEvent = new ParsedEvent(
            new DateTime(2026, 12, 17, 0, 0, 0, DateTimeKind.Utc), new EventSource(IngestionMethod.Udp, "192.0.2.1"), null, null, null, ValidationStatus.UnableToPatternMatch);

        Assert.Equal(
            """{"Timestamp":"2026-12-17T00:00:00Z","EventSource":{"IngestionMethod":"Udp","Source":"192.0.2.1"},"ValidationStatus":"UnableToPatternMatch"}""",
            JsonSerializer.Serialize(parsedEvent, SerializationOptions.Ndjson));
    }

    [Fact]
    public void Uploaded_event_carries_the_direction_fields_inside_its_parse_result()
    {
        var bundleEvent = new BundleEvent(
            new DateTime(2026, 12, 17, 0, 0, 0, DateTimeKind.Utc),
            null,
            "Fortigate",
            Event with { Direction = EventDirection.Outbound, DirectionSource = DirectionSource.AddressTest },
            null);

        var json = JsonSerializer.Serialize(bundleEvent, SerializationOptions.Ndjson);

        Assert.Contains(""""Action":"Allow","IsSourceLocal":false,"IsDestinationLocal":false,"Direction":"Outbound","DirectionSource":"AddressTest"}"""", json);
    }

    private static string Serialise(ParseResult parseResult, string options) =>
        JsonSerializer.Serialize(
            parseResult,
            options == nameof(SerializationOptions.Ndjson) ? SerializationOptions.Ndjson : SerializationOptions.Default);
}
