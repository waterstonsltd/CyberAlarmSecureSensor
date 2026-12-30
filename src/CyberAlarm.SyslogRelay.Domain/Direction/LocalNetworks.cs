using System.Net;

namespace CyberAlarm.SyslogRelay.Domain.Direction;

/// <summary>
/// Which addresses are local to the member: the private ranges, link-local, IPv6 unique local, <c>100.64.0.0/10</c>
/// (carrier-grade NAT and transit networks between layered firewalls, never a real internet host) and the ranges in
/// <c>AdditionalLocalSubnet</c>.
/// </summary>
internal sealed class LocalNetworks
{
    private static readonly IPNetwork[] BuiltIn =
    [
        IPNetwork.Parse("10.0.0.0/8"),
        IPNetwork.Parse("172.16.0.0/12"),
        IPNetwork.Parse("192.168.0.0/16"),
        IPNetwork.Parse("169.254.0.0/16"),  // IPv4 link-local (RFC 3927)
        IPNetwork.Parse("100.64.0.0/10"),   // Shared address space (RFC 6598)
        IPNetwork.Parse("fc00::/7"),
        IPNetwork.Parse("fe80::/10"),        // IPv6 link-local (RFC 4291)
    ];

    private readonly IPNetwork[] _networks;

    /// <param name="additional">Extra ranges in CIDR form, separated by commas, semicolons or spaces.</param>
    public LocalNetworks(string? additional = null)
    {
        Additional = ParseList(additional, out var invalid);
        Invalid = invalid;
        _networks = [.. BuiltIn, .. Additional];
    }

    public IReadOnlyList<IPNetwork> Additional { get; }

    /// <summary>Gets the entries in the setting that are not valid CIDR ranges.</summary>
    public IReadOnlyList<string> Invalid { get; }

    /// <summary>Parses a list of ranges in CIDR form. A bare address counts as a single-address range.</summary>
    /// <param name="value">The list, separated by commas, semicolons or spaces.</param>
    /// <param name="invalid">Entries that could not be parsed.</param>
    /// <returns>The parsed ranges.</returns>
    public static IReadOnlyList<IPNetwork> ParseList(string? value, out IReadOnlyList<string> invalid)
    {
        var networks = new List<IPNetwork>();
        var bad = new List<string>();
        foreach (var entry in (value ?? string.Empty).Split([',', ';', ' '], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (IPNetwork.TryParse(entry, out var network))
            {
                networks.Add(network);
            }
            else if (IPAddress.TryParse(entry, out var address))
            {
                networks.Add(new(address, address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 32 : 128));
            }
            else
            {
                bad.Add(entry);
            }
        }

        invalid = bad;
        return networks;
    }

    public bool IsLocal(string? ip) =>
        !string.IsNullOrWhiteSpace(ip) && IPAddress.TryParse(ip, out var address) && IsLocal(address);

    public bool IsLocal(IPAddress address) => _networks.Any(network => network.Contains(address));
}
