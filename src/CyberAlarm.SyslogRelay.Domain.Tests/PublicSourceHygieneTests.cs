using System.Net;
using System.Text.RegularExpressions;

namespace CyberAlarm.SyslogRelay.Domain.Tests;

/// <summary>
/// The test projects and docs are published to the public GitHub mirror. Real public IP addresses and
/// MAC addresses taken from firewall logs can identify members and describe their networks, so test data
/// must use documentation values instead: IPv4 192.0.2.0/24, 198.51.100.0/24 or 203.0.113.0/24,
/// IPv6 2001:db8::/32, and MAC 00:00:5e:00:53:xx (RFC 7042). Private and other non-public ranges are fine.
/// </summary>
public sealed partial class PublicSourceHygieneTests
{
    // Well-known public addresses that identify nobody, and the Azure ranges quoted in docs/troubleshooting.md.
    private static readonly HashSet<string> AllowedPublicAddresses =
    [
        "1.1.1.1", "8.8.8.8", "8.8.4.4", // public DNS resolvers
        "1.2.3.4", "5.6.7.8",            // conventional placeholders
        "168.63.129.16",                 // Azure platform address (wireserver)
        "51.140.0.0", "51.105.0.0",      // Azure UK South prefixes in the troubleshooting guide
    ];

    // Ranges that are not public, or are reserved for documentation, benchmarking or version-like strings.
    private static readonly (uint Network, int PrefixLength)[] NonPublicRanges =
    [
        (Ipv4("0.0.0.0"), 8),
        (Ipv4("1.0.0.0"), 16),      // version strings such as 1.0.155.0
        (Ipv4("10.0.0.0"), 8),
        (Ipv4("100.64.0.0"), 10),
        (Ipv4("127.0.0.0"), 8),
        (Ipv4("169.254.0.0"), 16),
        (Ipv4("172.16.0.0"), 12),
        (Ipv4("192.0.2.0"), 24),
        (Ipv4("192.168.0.0"), 16),
        (Ipv4("198.18.0.0"), 15),
        (Ipv4("198.51.100.0"), 24),
        (Ipv4("203.0.113.0"), 24),
        (Ipv4("224.0.0.0"), 3),     // multicast, reserved and broadcast
    ];

    private static readonly string[] AllowedMacPrefixes = ["00:00:5e:00:53:", "02:00:00:"];

    [Fact]
    public void Test_data_and_docs_contain_no_real_public_ip_addresses()
    {
        var findings = new List<string>();

        foreach (var (path, text) in PublishedTextFiles())
        {
            foreach (Match match in Ipv4Pattern().Matches(text))
            {
                var value = match.Value;
                if (!IPAddress.TryParse(value, out var address) || AllowedPublicAddresses.Contains(value))
                {
                    continue;
                }

                var bytes = address.GetAddressBytes();
                var number = (uint)(bytes[0] << 24 | bytes[1] << 16 | bytes[2] << 8 | bytes[3]);
                if (!NonPublicRanges.Any(r => InRange(number, r.Network, r.PrefixLength)))
                {
                    findings.Add($"{path}: {value}");
                }
            }
        }

        Assert.True(
            findings.Count == 0,
            "Public IP addresses found in files published to the public mirror. Replace them with documentation " +
            "addresses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), keeping each replacement consistent within a test:\n" +
            string.Join('\n', findings.Distinct()));
    }

    [Fact]
    public void Test_data_and_docs_contain_no_real_mac_addresses()
    {
        var findings = new List<string>();

        foreach (var (path, text) in PublishedTextFiles())
        {
            foreach (Match match in MacPattern().Matches(text))
            {
                var value = match.Value.ToLowerInvariant();
                if (!AllowedMacPrefixes.Any(prefix => value.StartsWith(prefix, StringComparison.Ordinal)))
                {
                    findings.Add($"{path}: {value}");
                }
            }
        }

        Assert.True(
            findings.Count == 0,
            "MAC addresses found in files published to the public mirror. Use 00:00:5e:00:53:xx (RFC 7042), " +
            "or 02:00:00:… for longer link-layer headers:\n" +
            string.Join('\n', findings.Distinct()));
    }

    private static IEnumerable<(string Path, string Text)> PublishedTextFiles()
    {
        var root = FindRepositoryRoot();

        var testSources = Directory
            .EnumerateDirectories(Path.Combine(root, "src"), "*Tests*", SearchOption.TopDirectoryOnly)
            .Where(d => !Path.GetFileName(d).Contains("Corpus", StringComparison.OrdinalIgnoreCase)) // not mirrored
            .SelectMany(d => Directory.EnumerateFiles(d, "*.cs", SearchOption.AllDirectories))
            .Where(f => !IsBuildOutput(f));

        var docs = Directory.EnumerateFiles(Path.Combine(root, "docs"), "*.md", SearchOption.AllDirectories)
            .Append(Path.Combine(root, "README.md"));

        foreach (var file in testSources.Concat(docs).Where(File.Exists))
        {
            yield return (Path.GetRelativePath(root, file), File.ReadAllText(file));
        }
    }

    private static string FindRepositoryRoot()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory is not null && !Directory.Exists(Path.Combine(directory.FullName, "docs", "parsers")))
        {
            directory = directory.Parent;
        }

        Assert.True(directory is not null, "Could not find the repository root (a folder containing docs/parsers).");
        return directory!.FullName;
    }

    private static bool IsBuildOutput(string path) =>
        path.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}", StringComparison.Ordinal) ||
        path.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal);

    private static bool InRange(uint address, uint network, int prefixLength)
    {
        var mask = prefixLength == 0 ? 0u : uint.MaxValue << (32 - prefixLength);
        return (address & mask) == (network & mask);
    }

    private static uint Ipv4(string value)
    {
        var bytes = IPAddress.Parse(value).GetAddressBytes();
        return (uint)(bytes[0] << 24 | bytes[1] << 16 | bytes[2] << 8 | bytes[3]);
    }

    [GeneratedRegex(@"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])")]
    private static partial Regex Ipv4Pattern();

    [GeneratedRegex(@"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{2}:){5,}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:])")]
    private static partial Regex MacPattern();
}
