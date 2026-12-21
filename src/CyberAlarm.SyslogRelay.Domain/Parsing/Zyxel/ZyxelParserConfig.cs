namespace CyberAlarm.SyslogRelay.Domain.Parsing.Zyxel;

internal sealed class ZyxelParserConfig
{
    public string[] AllowActionValues { get; init; } = [];

    public string[] DenyActionValues { get; init; } = [];

    public string[] DropActionValues { get; init; } = [];

    public string[] SentBytesKeys { get; init; } = [];

    public string[] ReceivedBytesKeys { get; init; } = [];
}
