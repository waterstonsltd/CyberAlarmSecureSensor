using CyberAlarm.SyslogRelay.Common.Models;
using CyberAlarm.SyslogRelay.Domain.Direction;
using CyberAlarm.SyslogRelay.Domain.Pipeline;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;

namespace CyberAlarm.SyslogRelay.Domain.Tests.Direction;

public sealed class WanLearnerTests
{
    private static readonly FirewallKey Firewall = new("sender-a", "FGTEXAMPLE0001");
    private static readonly FirewallKey OtherFirewall = new("sender-a", "FGTEXAMPLE0002");
    private static readonly ParseResult PublicNat = Event("10.0.0.5", "203.0.113.5") with { TranslatedSourceIp = "198.51.100.7" };
    private static readonly ParseResult PrivateNat = Event("10.0.0.5", "203.0.113.5") with { TranslatedSourceIp = "10.255.0.2" };
    private const string Wan = "192.0.2.1";
    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 12, 17, 0, 0, 0, TimeSpan.Zero));

    [Fact]
    public void A_public_address_many_public_hosts_talk_to_is_learned()
    {
        var learner = Learner();

        ContactedBy(learner, Wan, 10);

        Assert.True(learner.IsWanAddress(Firewall, Wan));
        Assert.Equal(FirewallRole.InternetFacing, learner.GetRole(Firewall));
    }

    [Fact]
    public void Too_few_peers_are_not_enough()
    {
        var learner = Learner();

        ContactedBy(learner, Wan, 9);

        Assert.False(learner.IsWanAddress(Firewall, Wan));
        Assert.Equal(FirewallRole.Unknown, learner.GetRole(Firewall));
    }

    [Fact]
    public void A_scanner_sweeping_the_members_addresses_is_not_learned()
    {
        var learner = Learner();

        foreach (var target in Peers(100))
        {
            Observe(learner, "198.51.100.200", target);
        }

        Assert.Empty(learner.GetLearnedWans(Firewall));
    }

    [Fact]
    public void Several_wans_per_firewall_are_learned()
    {
        var learner = Learner();

        ContactedBy(learner, "192.0.2.1", 30);
        ContactedBy(learner, "192.0.2.2", 30, skip: 30);

        Assert.Equal(["192.0.2.1", "192.0.2.2"], learner.GetLearnedWans(Firewall).Order());
    }

    [Theory]
    [InlineData(49, false)]
    [InlineData(50, true)]
    public void A_quiet_backup_link_is_learned_by_the_absolute_floor(int backupPeers, bool learned)
    {
        var learner = Learner();
        ContactedBy(learner, "192.0.2.1", 400);

        ContactedBy(learner, "192.0.2.2", backupPeers, skip: 400);

        // 15% of the busiest (400) is 60, so only the floor of 50 can learn the backup.
        Assert.Equal(learned, learner.IsWanAddress(Firewall, "192.0.2.2"));
    }

    [Fact]
    public void A_new_address_after_a_failover_is_learned_within_minutes()
    {
        var learner = Learner();
        ContactedBy(learner, "192.0.2.1", 100);

        _time.Advance(TimeSpan.FromMinutes(2));
        ContactedBy(learner, "192.0.2.9", 15, skip: 100);

        Assert.True(learner.IsWanAddress(Firewall, "192.0.2.9"));
    }

    [Fact]
    public void A_public_translated_source_is_learned_directly()
    {
        var learner = Learner();

        learner.Observe(Firewall, Event("192.168.1.10", "203.0.113.5") with { TranslatedSourceIp = "198.51.100.7" });

        Assert.True(learner.IsWanAddress(Firewall, "198.51.100.7"));
        Assert.Equal(FirewallRole.InternetFacing, learner.GetRole(Firewall));
    }

    [Fact]
    public void Wans_are_learned_per_firewall()
    {
        var learner = Learner();

        ContactedBy(learner, Wan, 20);

        Assert.True(learner.IsWanAddress(Firewall, Wan));
        Assert.False(learner.IsWanAddress(OtherFirewall, Wan));
    }

    [Fact]
    public void Ipv6_wans_are_learned_as_a_64_prefix()
    {
        var learner = Learner();

        for (var i = 0; i < 20; i++)
        {
            Observe(learner, $"2001:db8:{i + 100:x}::1", "2001:db8:1:2::5");
        }

        Assert.True(learner.IsWanAddress(Firewall, "2001:db8:1:2::99"));
        Assert.False(learner.IsWanAddress(Firewall, "2001:db8:1:3::5"));
        Assert.Contains("2001:db8:1:2::/64", learner.GetLearnedWans(Firewall));
    }

    [Fact]
    public void Additional_wan_addresses_are_wans_of_every_firewall()
    {
        var learner = Learner("198.51.100.0/29, 2001:db8:9::/48");

        Assert.True(learner.IsWanAddress(new FirewallKey("sender-a", "any-firewall"), "198.51.100.6"));
        Assert.True(learner.IsWanAddress(new FirewallKey("sender-b", "other-firewall"), "2001:db8:9:1::1"));
        Assert.False(learner.IsWanAddress(new FirewallKey("sender-a", "any-firewall"), "198.51.100.8"));
    }

    [Theory]
    [InlineData(89, true)]
    [InlineData(91, false)]
    public void A_learned_wan_is_kept_for_90_days_after_it_was_last_seen(int days, bool kept)
    {
        var learner = Learner();
        ContactedBy(learner, Wan, 20);

        _time.Advance(TimeSpan.FromDays(days));
        learner.Maintain();

        Assert.Equal(kept, learner.IsWanAddress(Firewall, Wan));
    }

    [Fact]
    public void Traffic_keeps_a_wan_alive()
    {
        var learner = Learner();
        ContactedBy(learner, Wan, 20);

        _time.Advance(TimeSpan.FromDays(60));
        Observe(learner, "203.0.113.200", Wan);
        _time.Advance(TimeSpan.FromDays(60));
        learner.Maintain();

        Assert.True(learner.IsWanAddress(Firewall, Wan));
    }

    [Fact]
    public void Learned_wans_and_role_survive_a_restart()
    {
        var learner = Learner();
        ContactedBy(learner, Wan, 20);
        learner.Observe(OtherFirewall, PublicNat);

        var snapshot = learner.TakeSnapshotIfDue(force: true)!;
        var restarted = Learner();
        restarted.Restore(Roundtrip(snapshot));

        Assert.True(restarted.IsWanAddress(Firewall, Wan));
        Assert.Equal(FirewallRole.InternetFacing, restarted.GetRole(OtherFirewall));
    }

    [Fact]
    public void No_snapshot_is_taken_when_nothing_changed()
    {
        var learner = Learner();

        Assert.Null(learner.TakeSnapshotIfDue(force: true));
    }

    [Fact]
    public void A_firewall_with_only_private_translated_sources_stays_unknown()
    {
        var learner = Learner();

        learner.Observe(Firewall, PrivateNat);
        _time.Advance(TimeSpan.FromDays(3));
        learner.Observe(Firewall, PrivateNat);

        Assert.Equal(FirewallRole.Unknown, learner.GetRole(Firewall));
    }

    [Fact]
    public void A_translated_source_is_ignored_when_the_event_source_is_public()
    {
        var learner = Learner();

        learner.Observe(Firewall, Event("192.0.2.44", "203.0.113.5") with { TranslatedSourceIp = "198.51.100.7" });

        Assert.False(learner.IsWanAddress(Firewall, "198.51.100.7"));
        Assert.Equal(FirewallRole.Unknown, learner.GetRole(Firewall));
    }

    [Fact]
    public void A_public_translated_source_within_the_retention_period_means_internet_facing()
    {
        var learner = Learner();
        var privateNat = Event("10.0.0.5", "203.0.113.5") with { TranslatedSourceIp = "10.255.0.2" };

        learner.Observe(Firewall, Event("10.0.0.5", "203.0.113.5") with { TranslatedSourceIp = "198.51.100.7" });
        learner.Observe(Firewall, privateNat);
        _time.Advance(TimeSpan.FromDays(2));
        learner.Observe(Firewall, privateNat);

        Assert.Equal(FirewallRole.InternetFacing, learner.GetRole(Firewall));
    }

    [Fact]
    public void Layer_2_uses_the_learned_wans_on_public_to_public_events()
    {
        var learner = Learner();
        ContactedBy(learner, Wan, 20);
        var classifier = new DirectionClassifier(new LearnedWanDirection(learner));

        var outbound = classifier.Classify(Event(Wan, "203.0.113.50") with { IsSourceLocal = false, IsDestinationLocal = false }, Firewall);
        var inbound = classifier.Classify(Event("203.0.113.50", Wan) with { IsSourceLocal = false, IsDestinationLocal = false }, Firewall);
        var neither = classifier.Classify(Event("203.0.113.50", "198.51.100.60") with { IsSourceLocal = false, IsDestinationLocal = false }, Firewall);

        Assert.Equal(new DirectionDecision(EventDirection.Outbound, DirectionSource.LearnedWan, 2), outbound);
        Assert.Equal(new DirectionDecision(EventDirection.Inbound, DirectionSource.LearnedWan, 2), inbound);
        Assert.Null(neither.Direction);
    }

    [Fact]
    public void The_same_host_name_at_two_sources_learns_wans_independently()
    {
        var learner = Learner();
        var first = new FirewallKey("sender-a", "firewall");
        var second = new FirewallKey("sender-b", "firewall");

        learner.Observe(first, PublicNat);

        Assert.True(learner.IsWanAddress(first, "198.51.100.7"));
        Assert.False(learner.IsWanAddress(second, "198.51.100.7"));
    }

    [Fact]
    public void The_same_host_name_at_two_sources_has_independent_roles()
    {
        var learner = Learner();
        var first = new FirewallKey("sender-a", "firewall");
        var second = new FirewallKey("sender-b", "firewall");

        learner.Observe(first, PrivateNat);
        learner.Observe(second, PublicNat);

        Assert.Equal(FirewallRole.Unknown, learner.GetRole(first));
        Assert.Equal(FirewallRole.InternetFacing, learner.GetRole(second));
    }

    [Fact]
    public void A_serial_number_seen_at_a_new_source_after_a_failover_learns_there_without_disturbing_the_old_state()
    {
        var learner = Learner();
        var primary = new FirewallKey("sender-a", "FGTEXAMPLE0009");
        var standby = new FirewallKey("sender-b", "FGTEXAMPLE0009");
        learner.Observe(primary, PublicNat);

        learner.Observe(standby, Event("10.0.0.5", "203.0.113.5") with { TranslatedSourceIp = "198.51.100.8" });

        Assert.Equal(FirewallRole.InternetFacing, learner.GetRole(standby));
        Assert.Equal(["198.51.100.8"], learner.GetLearnedWans(standby));
        Assert.Equal(["198.51.100.7"], learner.GetLearnedWans(primary));
    }

    [Fact]
    public void Persistence_round_trips_the_source_and_device()
    {
        var learner = Learner();
        var first = new FirewallKey("sender-a", "firewall");
        var second = new FirewallKey("sender-b", "firewall");
        learner.Observe(first, PublicNat);
        learner.Observe(second, Event("10.0.0.5", "203.0.113.5") with { TranslatedSourceIp = "198.51.100.8" });

        var snapshot = Roundtrip(learner.TakeSnapshotIfDue(force: true)!);
        var restarted = Learner();
        restarted.Restore(snapshot);

        Assert.Equal(["8:sender-a|firewall", "8:sender-b|firewall"], snapshot.Devices.Keys.Order(StringComparer.Ordinal));
        Assert.Equal(["198.51.100.7"], restarted.GetLearnedWans(first));
        Assert.Equal(["198.51.100.8"], restarted.GetLearnedWans(second));
    }

    [Fact]
    public void A_failed_save_is_retried_after_the_retry_interval()
    {
        var learner = Learner();
        learner.Observe(Firewall, PublicNat);
        Assert.NotNull(learner.TakeSnapshotIfDue(force: true));
        Assert.Null(learner.TakeSnapshotIfDue(force: true));

        learner.MarkUnsaved();
        Assert.Null(learner.TakeSnapshotIfDue());

        _time.Advance(WanLearningThresholds.SaveRetryInterval);
        Assert.NotNull(learner.TakeSnapshotIfDue());
    }

    [Fact]
    public void Firewalls_whose_source_and_device_ids_join_to_the_same_text_have_separate_snapshot_entries()
    {
        var learner = Learner();
        learner.Observe(new FirewallKey("a|b", "c"), PublicNat);
        learner.Observe(new FirewallKey("a", "b|c"), PublicNat);

        var snapshot = learner.TakeSnapshotIfDue(force: true)!;

        Assert.Equal(2, snapshot.Devices.Count);
    }

    [Fact]
    public void A_file_in_the_old_format_is_discarded()
    {
        const string OldFormat = """{"Devices":{"firewall":{"Wans":[{"Address":"198.51.100.7","FirstLearned":"2026-12-16T00:00:00+00:00","LastSeen":"2026-12-16T00:00:00+00:00","Evidence":"TranslatedSource"}]}}}""";
        var learner = Learner();

        learner.Restore(System.Text.Json.JsonSerializer.Deserialize<LearnedWanSnapshot>(OldFormat, SerializationOptions.Default)!);

        Assert.Empty(learner.GetDevices());
    }

    [Fact]
    public void Configured_wan_addresses_make_every_firewall_internet_facing()
    {
        var learner = Learner("198.51.100.0/29");

        learner.Observe(Firewall, PrivateNat);

        Assert.Equal(FirewallRole.InternetFacing, learner.GetRole(Firewall));
    }

    [Fact]
    public void A_firewall_not_seen_for_the_retention_period_is_retired_from_memory_and_the_saved_state()
    {
        var learner = Learner();
        learner.Observe(Firewall, PublicNat);
        learner.Observe(OtherFirewall, Event("10.0.0.5", "192.168.1.10"));

        _time.Advance(TimeSpan.FromDays(89));
        learner.Observe(OtherFirewall, Event("10.0.0.5", "192.168.1.10"));
        _time.Advance(TimeSpan.FromDays(2));
        learner.Maintain();

        Assert.Equal([OtherFirewall], learner.GetDevices());
        Assert.Equal([OtherFirewall.ToUniqueKey()], learner.TakeSnapshotIfDue(force: true)!.Devices.Keys);
    }

    [Fact]
    public void A_retired_firewall_that_returns_starts_afresh()
    {
        var learner = Learner();
        learner.Observe(Firewall, PublicNat);
        _time.Advance(TimeSpan.FromDays(91));
        learner.Maintain();

        learner.Observe(Firewall, Event("10.0.0.5", "192.168.1.10"));

        Assert.Empty(learner.GetLearnedWans(Firewall));
        Assert.Equal(FirewallRole.Unknown, learner.GetRole(Firewall));
    }

    [Fact]
    public void The_least_recently_seen_firewalls_are_retired_at_the_cap()
    {
        var learner = Learner();
        for (var i = 0; i < WanLearningThresholds.MaxDevices; i++)
        {
            learner.Observe(new FirewallKey("sender-a", $"firewall-{i}"), Event("10.0.0.5", "192.168.1.10"));
            _time.Advance(TimeSpan.FromSeconds(1));
        }

        learner.Observe(new FirewallKey("sender-a", "firewall-new"), Event("10.0.0.5", "192.168.1.10"));

        var devices = learner.GetDevices();
        Assert.Equal(WanLearningThresholds.MaxDevices - (WanLearningThresholds.MaxDevices / 10) + 1, devices.Count);
        Assert.DoesNotContain(new FirewallKey("sender-a", "firewall-0"), devices);
        Assert.Contains(new FirewallKey("sender-a", $"firewall-{WanLearningThresholds.MaxDevices - 1}"), devices);
        Assert.Contains(new FirewallKey("sender-a", "firewall-new"), devices);
    }

    private static ParseResult Event(string source, string destination) =>
        new(source, destination, 51000, 443, EventProtocol.Tcp, EventAction.Allow);

    private static LearnedWanSnapshot Roundtrip(LearnedWanSnapshot snapshot) =>
        System.Text.Json.JsonSerializer.Deserialize<LearnedWanSnapshot>(
            System.Text.Json.JsonSerializer.Serialize(snapshot, SerializationOptions.Default),
            SerializationOptions.Default)!;

    private static void Observe(WanLearner learner, string source, string destination) =>
        learner.Observe(Firewall, Event(source, destination));

    private static void ContactedBy(WanLearner learner, string wan, int peers, int skip = 0)
    {
        foreach (var peer in Peers(skip + peers).Skip(skip))
        {
            Observe(learner, peer, wan);
        }
    }

    private static IEnumerable<string> Peers(int count) =>
        Enumerable.Range(0, 254).Select(i => $"203.0.113.{i + 1}")
            .Concat(Enumerable.Range(0, 254).Select(i => $"198.51.100.{i + 1}"))
            .Concat(Enumerable.Range(10, 244).Select(i => $"192.0.2.{i + 1}"))
            .Take(count);

    private WanLearner Learner(string additionalWans = "") =>
        new(
            Options.Create(new PipelineOptions()),
            Options.Create(new RelayOptions { AdditionalWanAddresses = additionalWans }),
            _time,
            null,
            Substitute.For<ILogger<WanLearner>>());
}
