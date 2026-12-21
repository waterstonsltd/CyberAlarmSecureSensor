namespace CyberAlarm.SyslogRelay.Domain.Direction;

/// <summary>Whether a firewall faces the internet, as far as the relay can prove. For diagnostics only; it never changes what is uploaded.</summary>
internal enum FirewallRole
{
    /// <summary>No evidence either way.</summary>
    Unknown,

    /// <summary>A learned WAN, a public translated source or a configured WAN, within the retention period.</summary>
    InternetFacing,
}
