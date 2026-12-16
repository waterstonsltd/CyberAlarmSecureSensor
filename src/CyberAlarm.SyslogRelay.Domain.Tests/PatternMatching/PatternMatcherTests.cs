using CyberAlarm.SyslogRelay.Domain.Tests.Builders;

namespace CyberAlarm.SyslogRelay.Domain.Tests.PatternMatching;

public sealed class PatternMatcherTests
{
    private readonly PatternMatcherBuilder _builder = new();

    [Fact]
    public void PatternMatcher_should_sort_patterns_by_priority()
    {
        // Arrange
        var nonMatchingPattern = new PatternBuilder()
            .WithPriority(1)
            .WithStartsWithRule(["x"])
            .Build();
        var matchingPattern = new PatternBuilder()
            .WithPriority(10)
            .WithStartsWithRule(["x"])
            .Build();

        var unitUnderTest = _builder
            .WithPatterns(nonMatchingPattern, matchingPattern)
            .Build();

        // Act
        var result = unitUnderTest.TryMatch("x", out var match);

        // Assert
        Assert.True(result);
        Assert.NotNull(match);
        Assert.Equal(matchingPattern.Name, match.PatternName);
    }

    [Fact]
    public void TryMatch_should_return_false_when_no_patterns_are_passed()
    {
        // Arrange
        var unitUnderTest = _builder.Build();

        // Act
        var result = unitUnderTest.TryMatch("x", out var match);

        // Assert
        Assert.False(result);
        Assert.Null(match);
    }

    [Fact]
    public void TryMatch_should_return_false_when_pattern_with_multiple_rules_is_not_matched()
    {
        // Arrange
        var pattern = new PatternBuilder()
            .WithStartsWithRule(["a", "b", "c"])
            .WithEndsWithRule(["x", "y", "z"])
            .WithLengthRangeRule(3)
            .Build();

        var unitUnderTest = _builder
            .WithPatterns(pattern)
            .Build();

        // Act
        var result = unitUnderTest.TryMatch("az", out var match);

        // Assert
        Assert.False(result);
        Assert.Null(match);
    }

    [Fact]
    public void TryMatch_should_return_true_when_log_matches_pattern_with_multiple_rules()
    {
        // Arrange
        var pattern = new PatternBuilder()
            .WithStartsWithRule(["a", "b", "c"])
            .WithEndsWithRule(["x", "y", "z"])
            .WithLengthRangeRule(3)
            .Build();

        var unitUnderTest = _builder
            .WithPatterns(pattern)
            .Build();

        // Act
        var result = unitUnderTest.TryMatch("a2z", out var match);

        // Assert
        Assert.True(result);
        Assert.NotNull(match);
        Assert.Equal(pattern.Name, match.PatternName);
    }

    [Fact]
    public void TryMatch_should_match_fortigate_traffic_and_utm_records()
    {
        var pattern = new PatternBuilder()
            .WithContainsAnyRule(["devname=", "type=traffic"])
            .Build();

        var unitUnderTest = _builder
            .WithPatterns(pattern)
            .Build();

        Assert.True(unitUnderTest.TryMatch("devname=\"firewall\" type=\"traffic\"", out _));
        Assert.True(unitUnderTest.TryMatch("devname=\"firewall\" type=\"utm\"", out _));
    }

    [Fact]
    public void TryMatch_should_return_false_when_pattern_with_startswith_rule_is_not_matched()
    {
        // Arrange
        var pattern1 = new PatternBuilder()
            .WithStartsWithRule(["a", "b", "c"])
            .Build();
        var pattern2 = new PatternBuilder()
            .WithStartsWithRule(["1", "z"])
            .Build();

        var unitUnderTest = _builder
            .WithPatterns(pattern1, pattern2)
            .Build();

        // Act
        var result = unitUnderTest.TryMatch("x", out var match);

        // Assert
        Assert.False(result);
        Assert.Null(match);
    }

    [Fact]
    public void TryMatch_should_return_true_when_log_matches_pattern_with_startswith_rule()
    {
        // Arrange
        var nonMatchingPattern = new PatternBuilder()
            .WithStartsWithRule(["a", "b", "c"])
            .Build();
        var matchingPattern = new PatternBuilder()
            .WithStartsWithRule(["1", "z"])
            .Build();

        var unitUnderTest = _builder
            .WithPatterns(nonMatchingPattern, matchingPattern)
            .Build();

        // Act
        var result = unitUnderTest.TryMatch("zyx", out var match);

        // Assert
        Assert.True(result);
        Assert.NotNull(match);
        Assert.Equal(matchingPattern.Name, match.PatternName);
    }

    [Fact]
    public void TryMatch_should_return_false_when_pattern_with_endswith_rule_is_not_matched()
    {
        // Arrange
        var pattern1 = new PatternBuilder()
            .WithEndsWithRule(["a", "b", "c"])
            .Build();
        var pattern2 = new PatternBuilder()
            .WithEndsWithRule(["1", "z"])
            .Build();

        var unitUnderTest = _builder
            .WithPatterns(pattern1, pattern2)
            .Build();

        // Act
        var result = unitUnderTest.TryMatch("x", out var match);

        // Assert
        Assert.False(result);
        Assert.Null(match);
    }

    [Fact]
    public void TryMatch_should_return_true_when_log_matches_pattern_with_endswith_rule()
    {
        // Arrange
        var nonMatchingPattern = new PatternBuilder()
            .WithEndsWithRule(["a", "b", "c"])
            .Build();
        var matchingPattern = new PatternBuilder()
            .WithEndsWithRule(["1", "z"])
            .Build();

        var unitUnderTest = _builder
            .WithPatterns(nonMatchingPattern, matchingPattern)
            .Build();

        // Act
        var result = unitUnderTest.TryMatch("xyz", out var match);

        // Assert
        Assert.True(result);
        Assert.NotNull(match);
        Assert.Equal(matchingPattern.Name, match.PatternName);
    }

    [Fact]
    public void TryMatch_should_return_false_when_pattern_with_containsall_rule_is_not_matched()
    {
        // Arrange
        var pattern1 = new PatternBuilder()
            .WithContainsAllRule(["a", "b", "c"])
            .Build();
        var pattern2 = new PatternBuilder()
            .WithContainsAllRule(["1", "z"])
            .Build();

        var unitUnderTest = _builder
            .WithPatterns(pattern1, pattern2)
            .Build();

        // Act
        var result = unitUnderTest.TryMatch("x", out var match);

        // Assert
        Assert.False(result);
        Assert.Null(match);
    }

    [Fact]
    public void TryMatch_should_return_true_when_log_matches_pattern_with_containsall_rule()
    {
        // Arrange
        var nonMatchingPattern = new PatternBuilder()
            .WithContainsAllRule(["a", "b", "c"])
            .Build();
        var matchingPattern = new PatternBuilder()
            .WithContainsAllRule(["1", "z"])
            .Build();

        var unitUnderTest = _builder
            .WithPatterns(nonMatchingPattern, matchingPattern)
            .Build();

        // Act
        var result = unitUnderTest.TryMatch("z1", out var match);

        // Assert
        Assert.True(result);
        Assert.NotNull(match);
        Assert.Equal(matchingPattern.Name, match.PatternName);
    }

    [Fact]
    public void TryMatch_should_return_false_when_pattern_with_containsany_rule_is_not_matched()
    {
        // Arrange
        var pattern1 = new PatternBuilder()
            .WithContainsAnyRule(["a", "b", "c"])
            .Build();
        var pattern2 = new PatternBuilder()
            .WithContainsAnyRule(["1", "z"])
            .Build();

        var unitUnderTest = _builder
            .WithPatterns(pattern1, pattern2)
            .Build();

        // Act
        var result = unitUnderTest.TryMatch("x", out var match);

        // Assert
        Assert.False(result);
        Assert.Null(match);
    }

    [Fact]
    public void TryMatch_should_return_true_when_log_matches_pattern_with_containsany_rule()
    {
        // Arrange
        var nonMatchingPattern = new PatternBuilder()
            .WithContainsAnyRule(["a", "b", "c"])
            .Build();
        var matchingPattern = new PatternBuilder()
            .WithContainsAnyRule(["1", "z"])
            .Build();

        var unitUnderTest = _builder
            .WithPatterns(nonMatchingPattern, matchingPattern)
            .Build();

        // Act
        var result = unitUnderTest.TryMatch("xyz", out var match);

        // Assert
        Assert.True(result);
        Assert.NotNull(match);
        Assert.Equal(matchingPattern.Name, match.PatternName);
    }

    [Fact]
    public void TryMatch_should_return_false_when_pattern_with_minimummatches_rule_is_not_matched()
    {
        // Arrange
        var pattern1 = new PatternBuilder()
            .WithMinimumMatchesRule(["ab", "cd", "ef"], 3)
            .Build();
        var pattern2 = new PatternBuilder()
            .WithMinimumMatchesRule(["12", "yz"], 3)
            .Build();

        var unitUnderTest = _builder
            .WithPatterns(pattern1, pattern2)
            .Build();

        // Act
        var result = unitUnderTest.TryMatch("xyz xyz", out var match);

        // Assert
        Assert.False(result);
        Assert.Null(match);
    }

    [Fact]
    public void TryMatch_should_return_true_when_log_matches_pattern_with_minimummatches_rule()
    {
        // Arrange
        var nonMatchingPattern = new PatternBuilder()
            .WithMinimumMatchesRule(["ab", "cd", "ef"], 3)
            .Build();
        var matchingPattern = new PatternBuilder()
            .WithMinimumMatchesRule(["12", "yz"], 3)
            .Build();

        var unitUnderTest = _builder
            .WithPatterns(nonMatchingPattern, matchingPattern)
            .Build();

        // Act
        var result = unitUnderTest.TryMatch("xyz xyz xyz", out var match);

        // Assert
        Assert.True(result);
        Assert.NotNull(match);
        Assert.Equal(matchingPattern.Name, match.PatternName);
    }

    [Fact]
    public void TryMatch_should_return_false_when_pattern_with_lengthrange_rule_is_not_matched()
    {
        // Arrange
        var pattern1 = new PatternBuilder()
            .WithLengthRangeRule(3)
            .Build();
        var pattern2 = new PatternBuilder()
            .WithLengthRangeRule(5)
            .Build();

        var unitUnderTest = _builder
            .WithPatterns(pattern1, pattern2)
            .Build();

        // Act
        var result = unitUnderTest.TryMatch("x", out var match);

        // Assert
        Assert.False(result);
        Assert.Null(match);
    }

    [Fact]
    public void TryMatch_should_return_true_when_log_matches_pattern_with_lengthrange_rule()
    {
        // Arrange
        var nonMatchingPattern = new PatternBuilder()
            .WithLengthRangeRule(5)
            .Build();
        var matchingPattern = new PatternBuilder()
            .WithLengthRangeRule(3)
            .Build();

        var unitUnderTest = _builder
            .WithPatterns(nonMatchingPattern, matchingPattern)
            .Build();

        // Act
        var result = unitUnderTest.TryMatch("xyz", out var match);

        // Assert
        Assert.True(result);
        Assert.NotNull(match);
        Assert.Equal(matchingPattern.Name, match.PatternName);
    }

    [Fact]
    public void TryMatch_should_match_cisco_firepower_log()
    {
        // Arrange — mirrors the narrowed Cisco Firepower pattern rules in docs/parsers/cisco-firepower.json
        var pattern = new PatternBuilder()
            .WithContainsAnyRule(["%FTD-", "%NGIPS-"])
            .WithContainsAllRule(["AccessControlRuleAction:"])
            .WithMustNotContainRule(["%ASA-", "%FWSM-", "%PIX-", "CEF:"])
            .Build();

        var unitUnderTest = _builder
            .WithPatterns(pattern)
            .Build();

        const string ftdLog = "<166>2026-02-12T14:05:27Z %FTD-1-430002: EventPriority: Low, AccessControlRuleAction: Block, SrcIP: 10.20.1.4, DstIP: 85.30.190.138";

        // Act
        var result = unitUnderTest.TryMatch(ftdLog, out var match);

        // Assert
        Assert.True(result);
        Assert.NotNull(match);
        Assert.Equal(pattern.Name, match.PatternName);
    }

    [Fact]
    public void TryMatch_should_match_cisco_ngips_log()
    {
        // Arrange — older Sourcefire/NGIPS devices use %NGIPS- prefix with the same body format
        var pattern = new PatternBuilder()
            .WithContainsAnyRule(["%FTD-", "%NGIPS-"])
            .WithContainsAllRule(["AccessControlRuleAction:"])
            .WithMustNotContainRule(["%ASA-", "%FWSM-", "%PIX-", "CEF:"])
            .Build();

        var unitUnderTest = _builder
            .WithPatterns(pattern)
            .Build();

        const string ngipsLog = "<113>2026-02-12T14:05:27Z %NGIPS-1-430002: EventPriority: Low, AccessControlRuleAction: Block, SrcIP: 10.20.1.4, DstIP: 85.30.190.138";

        // Act
        var result = unitUnderTest.TryMatch(ngipsLog, out var match);

        // Assert
        Assert.True(result);
        Assert.NotNull(match);
        Assert.Equal(pattern.Name, match.PatternName);
    }

    [Fact]
    public void TryMatch_should_not_match_cisco_firepower_pattern_for_cisco_asa_log()
    {
        // Arrange — ASA log must NOT match the Firepower pattern (MustNotContain: %ASA-)
        var pattern = new PatternBuilder()
            .WithContainsAnyRule(["%FTD-", "%NGIPS-"])
            .WithContainsAllRule(["AccessControlRuleAction:"])
            .WithMustNotContainRule(["%ASA-", "%FWSM-", "%PIX-", "CEF:"])
            .Build();

        var unitUnderTest = _builder
            .WithPatterns(pattern)
            .Build();

        const string asaLog = "<164>Apr 17 2026 10:00:00 asa-fw %ASA-4-106023: Deny tcp src inside:192.168.1.100/1234 dst outside:1.2.3.4/80";

        // Act
        var result = unitUnderTest.TryMatch(asaLog, out var match);

        // Assert
        Assert.False(result);
        Assert.Null(match);
    }

    [Fact]
    public void TryMatch_should_match_cisco_firepower_asa_style_log()
    {
        // Arrange — mirrors the Cisco Firepower (ASA-style) pattern rules in docs/parsers/cisco-firepower-asa.json
        var pattern = new PatternBuilder()
            .WithContainsAnyRule(["%FTD-", "%NGIPS-"])
            .WithMustNotContainRule(["%ASA-", "%FWSM-", "%PIX-", "CEF:", "AccessControlRuleAction:"])
            .Build();

        var unitUnderTest = _builder
            .WithPatterns(pattern)
            .Build();

        const string ftdAsaLog = "<166>Apr 24 2026 13:45:44: %FTD-6-302013: Built inbound TCP connection 350490047 for admin:10.80.51.225/50823 (10.80.51.225/50823) to outside:54.194.25.164/443 (54.194.25.164/443)";

        // Act
        var result = unitUnderTest.TryMatch(ftdAsaLog, out var match);

        // Assert
        Assert.True(result);
        Assert.NotNull(match);
        Assert.Equal(pattern.Name, match.PatternName);
    }

    [Fact]
    public void TryMatch_should_not_match_cisco_firepower_structured_pattern_for_asa_style_ftd_log()
    {
        // Arrange — ASA-style %FTD- log (no AccessControlRuleAction:) must not match the structured Firepower pattern
        var pattern = new PatternBuilder()
            .WithContainsAnyRule(["%FTD-", "%NGIPS-"])
            .WithContainsAllRule(["AccessControlRuleAction:"])
            .WithMustNotContainRule(["%ASA-", "%FWSM-", "%PIX-", "CEF:"])
            .Build();

        var unitUnderTest = _builder
            .WithPatterns(pattern)
            .Build();

        const string ftdAsaLog = "<164>Apr 24 2026 13:45:44: %FTD-4-106023: Deny udp src admin:10.80.50.54/62931 dst outside:104.21.59.200/443 by access-group \"CSM_FW_ACL_\"";

        // Act
        var result = unitUnderTest.TryMatch(ftdAsaLog, out var match);

        // Assert
        Assert.False(result);
        Assert.Null(match);
    }

    [Theory]
    [InlineData("<7>May 27 11:16:20 smoothwall smoothwall[6476]: Alert user Email/SMS")]
    [InlineData("<7>May 27 11:16:20 smoothwall smoothwall[6476]: Checking watch 389fe72c-3547-11f0-bea2-c9a05bc93634")]
    [InlineData("<7>May 27 11:16:20 smoothwall smoothwall[6476]: Querying ruleset abuse")]
    [InlineData("<7>May 27 11:16:20 smoothwall smoothwall[6476]: Index for data/access.log.1779836465 found on HDD")]
    [InlineData("<7>May 27 11:16:20 smoothwall smoothwall[6476]: Index for data/access.log.1779836465 will be at /var/log/woodshed/local/guardian3")]
    [InlineData("<7>May 27 11:16:20 smoothwall smoothwall[6476]: No safeguarding breaches found for this watch")]
    [InlineData("<15>May 27 11:01:03 smoothwall autoquery.pl: Index for data/access.log.1779750065")]
    [InlineData("<85>May 27 11:16:48 smoothwall sudo: datastore : TTY=unknown ; PWD=/ ; USER=root")]
    [InlineData("<86>May 27 11:06:48 smoothwall sudo: pam_unix(sudo:session): session opened for user root")]
    public void TryMatch_should_match_smoothwall_system_noise_pattern(string log)
    {
        // Arrange — mirrors the Smoothwall System Noise pattern rules in docs/parsers/smoothwall-system-noise.json
        var pattern = new PatternBuilder()
            .WithContainsAnyRule(["smoothwall[", "autoquery.pl:", "smoothwall sudo:", "pam_unix(sudo:session)"])
            .WithMustNotContainRule(["firewall:", "kernel:"])
            .Build();

        var unitUnderTest = _builder
            .WithPatterns(pattern)
            .Build();

        // Act
        var result = unitUnderTest.TryMatch(log, out var match);

        // Assert
        Assert.True(result);
        Assert.NotNull(match);
        Assert.Equal(pattern.Name, match.PatternName);
    }

    [Theory]
    [InlineData("<13>May 27 11:16:11 smoothwall firewall: {\"action\":\"accept\",\"date\":1779876970,\"dpt\":123,\"dst\":\"45.154.197.21\"}")]
    [InlineData("<13>May 27 11:16:11 smoothwall firewall: {\"action\":\"reject\",\"date\":1779876970,\"dpt\":60894,\"dst\":\"192.168.1.2\"}")]
    public void TryMatch_should_not_match_smoothwall_system_noise_pattern_for_firewall_logs(string log)
    {
        // Arrange — firewall logs should NOT match the noise pattern (MustNotContain: firewall:)
        var pattern = new PatternBuilder()
            .WithContainsAnyRule(["smoothwall[", "autoquery.pl:", "smoothwall sudo:", "pam_unix(sudo:session)"])
            .WithMustNotContainRule(["firewall:", "kernel:"])
            .Build();

        var unitUnderTest = _builder
            .WithPatterns(pattern)
            .Build();

        // Act
        var result = unitUnderTest.TryMatch(log, out var match);

        // Assert
        Assert.False(result);
        Assert.Null(match);
    }

    [Theory]
    [InlineData("x smoothwall kernel: ACCEPT_FORWARD IN=green0 OUT=red0 SRC=192.0.2.1 DST=10.0.1.50")]
    public void TryMatch_should_not_match_smoothwall_system_noise_pattern_for_kernel_logs(string log)
    {
        // Arrange — kernel logs should NOT match the noise pattern (MustNotContain: kernel:)
        var pattern = new PatternBuilder()
            .WithContainsAnyRule(["smoothwall[", "autoquery.pl:", "smoothwall sudo:", "pam_unix(sudo:session)"])
            .WithMustNotContainRule(["firewall:", "kernel:"])
            .Build();

        var unitUnderTest = _builder
            .WithPatterns(pattern)
            .Build();

        // Act
        var result = unitUnderTest.TryMatch(log, out var match);

        // Assert
        Assert.False(result);
        Assert.Null(match);
    }

    [Theory]
    [InlineData("kernel: [ipv6-INP-filter-default-D] SRC=fc00::1 DST=fc00::2")]
    [InlineData("kernel: [ipv4-INP-filter-default-D] SRC=172.17.1.2 DST=8.8.8.8")]
    [InlineData("kernel: [DST-NAT-1] SRC=172.17.1.2 DST=8.8.8.8")]
    [InlineData("kernel: [local-default-D]IN=eth0 OUT= SRC=172.17.1.2 DST=8.8.8.8")]
    [InlineData("kernel: message repeated 2 times: [[local-default-D]IN=eth0 OUT= SRC=172.17.1.2 DST=8.8.8.8 ]")]
    public void TryMatch_should_match_exacube_faros_firewall_pattern(string log)
    {
        // Arrange — mirrors docs/parsers/exacube-faros.json.
        var pattern = new PatternBuilder()
            .WithContainsAllRule(["kernel: ", "SRC=", "DST="])
            .WithContainsAnyRule(["[ipv4-INP-filter-default-", "[ipv6-INP-filter-default-", "[DST-NAT-", "[local-default-"])
            .Build();

        var unitUnderTest = _builder
            .WithPatterns(pattern)
            .Build();

        // Act
        var result = unitUnderTest.TryMatch(log, out var match);

        // Assert
        Assert.True(result);
        Assert.NotNull(match);
        Assert.Equal(pattern.Name, match.PatternName);
    }

    [Theory]
    [InlineData("2024-01-15 10:30:45 Allow 192.168.1.100 192.0.2.8 DNS/udp 54321 53", true)]
    [InlineData("2024-01-15 10:32:00 Firebox Deny 10.20.1.4 198.51.100.144 HTTPS/tcp 63845 443", true)]
    [InlineData("<140>Jan 15 10:30:45 host 801000000000 (2024-01-15T10:30:45) firewall: msg_id=\"3000-0148\" Allow 1-Trusted 0-External 60 tcp/tcp 20 10.0.0.1 192.0.2.8", false)]
    [InlineData("<140>Jan 15 10:30:45 host app[123]: Allow 10.0.0.1 192.0.2.8 HTTPS/tcp 1 443", false)]
    public void TryMatch_should_match_watchguard_dimension_lines_only(string log, bool expected)
    {
        // Arrange — mirrors docs/parsers/watchguard-dimension.json.
        var pattern = new PatternBuilder()
            .WithContainsAnyRule([" Allow ", " Deny "])
            .WithContainsAnyRule(["DNS/udp", "DNS/tcp", "HTTP/tcp", "HTTPS/tcp", "FTP/tcp", "SMTP/tcp", "POP3/tcp", "IMAP/tcp", "TCP/tcp", "UDP/udp", "ICMP/icmp", "/tcp", "/udp"])
            .WithMustNotContainRule(["]: ", "msg_id=", "firewall:", "CEF:", "kernel:", "%ASA-", "%FTD-", "devname=", "log_type=", "filterlog"])
            .Build();

        var unitUnderTest = _builder
            .WithPatterns(pattern)
            .Build();

        // Act
        var result = unitUnderTest.TryMatch(log, out _);

        // Assert
        Assert.Equal(expected, result);
    }

    [Theory]
    [InlineData("<14>Aug 19 05:53:04 EXAHW00002B2F3 charon-systemd[7036]: sending DPD request")]
    [InlineData("<14>Aug 19 05:53:04 EXAHW00002B2F3 charon-systemd[7036]: generating INFORMATIONAL request 6386 [ ]")]
    [InlineData("<14>Aug 19 11:10:18 EXAHW00002B2F3 netdata[4094]: time=2026-08-19T10:10:18.273+00:00 comm=netdata source=access level=info req_method=GET code=200")]
    public void TryMatch_should_match_exacube_faros_system_noise_pattern(string log)
    {
        // Arrange — mirrors docs/parsers/exacube-faros-system-noise.json.
        var pattern = new PatternBuilder()
            .WithContainsAnyRule(["charon-systemd[", "netdata["])
            .WithMustNotContainRule(["SRC=", "DST="])
            .Build();

        var unitUnderTest = _builder
            .WithPatterns(pattern)
            .Build();

        // Act
        var result = unitUnderTest.TryMatch(log, out var match);

        // Assert
        Assert.True(result);
        Assert.NotNull(match);
        Assert.Equal(pattern.Name, match.PatternName);
    }

    [Theory]
    [InlineData("<14>Sep 29 13:34:42 host logforwarder CEF:0|Palo Alto Networks|LF|2.0|TRAFFIC|deny|3|src=10.0.0.1 dst=203.0.113.10 act=drop", true)]
    [InlineData("<14>Sep 29 14:21:30 host logforwarder CEF:0|Palo Alto Networks|LF|2.0|THREAT|vulnerability|5|src=203.0.113.51 dst=198.51.100.131 act=alert", true)]
    [InlineData("CEF:0|Palo Alto Networks|PAN-OS|2.0|TRAFFIC|end|3|src=192.0.2.1 dst=10.0.1.50 act=deny", true)]
    [InlineData("CEF:0|Palo Alto Networks|PAN-OS|2.0|THREAT|url|3|src=192.0.2.1 dst=10.0.1.50 act=alert", true)]
    [InlineData("CEF:0|Palo Alto Networks|LF|2.0|SYSTEM|general|3|msg=something", false)]
    [InlineData("CEF:0|Palo Alto Networks|Other|2.0|TRAFFIC|end|3|src=192.0.2.1", false)]
    [InlineData("<14>Sep 29 13:34:42 host |Palo Alto Networks|LF|2.0|TRAFFIC|deny|3|src=10.0.0.1", false)]
    public void TryMatch_should_match_palo_alto_cef_pattern(string log, bool expected)
    {
        // Arrange — mirrors docs/parsers/paloalto-cef.json
        var pattern = new PatternBuilder()
            .WithContainsAllRule(["CEF:"])
            .WithContainsAnyRule(["|Palo Alto Networks|PAN-OS|", "|Palo Alto Networks|LF|"])
            .WithContainsAnyRule(["|TRAFFIC|", "|THREAT|"])
            .Build();

        var unitUnderTest = _builder
            .WithPatterns(pattern)
            .Build();

        // Act
        var result = unitUnderTest.TryMatch(log, out _);

        // Assert
        Assert.Equal(expected, result);
    }
}
