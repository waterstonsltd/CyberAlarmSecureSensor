namespace CyberAlarm.SyslogRelay.Domain.Direction;

/// <summary>How <see cref="ReplyDetector"/> recognised a reply.</summary>
internal enum ReplyMethod
{
    /// <summary>The TCP flags show a later packet, not a connection start. Precise.</summary>
    TcpFlags,

    /// <summary>No TCP flags logged; a well-known service source port to an ephemeral destination port. A heuristic.</summary>
    PortPattern,
}
