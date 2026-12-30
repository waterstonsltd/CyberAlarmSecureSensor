using System.Text;
using System.Text.RegularExpressions;

namespace CyberAlarm.SyslogRelay.Domain.Parsing;

/// <summary>
/// Reads the common name (CN) from an X.500 distinguished name such as <c>CN=gateway-name,O=management.example</c>, the
/// form some products use to name a device. A CEF writer escapes the equals signs (<c>CN\=gateway-name,O\=...</c>);
/// both forms are read.
/// </summary>
internal static partial class DistinguishedName
{
    /// <summary>Gets a value indicating whether a value starts with an attribute assignment, like <c>CN=</c> or <c>O\=</c>.</summary>
    public static bool IsDistinguishedName(string value) => AttributeStart().IsMatch(value);

    /// <summary>Gets the first CN in a distinguished name, unescaped, or null when there is none or it is empty.</summary>
    public static string? GetCommonName(string value)
    {
        var current = new StringBuilder();
        var i = 0;
        while (i <= value.Length)
        {
            if (i < value.Length && value[i] == '\\' && i + 1 < value.Length)
            {
                // CEF escapes '=' as '\=', which here is still the attribute separator.
                current.Append(value[i + 1] == '=' ? "=" : $"\\{value[i + 1]}");
                i += 2;
                continue;
            }

            if (i == value.Length || value[i] == ',')
            {
                if (CommonNameOf(current.ToString()) is { } name)
                {
                    return name;
                }

                current.Clear();
            }
            else
            {
                current.Append(value[i]);
            }

            i++;
        }

        return null;
    }

    private static string? CommonNameOf(string component)
    {
        var separator = component.IndexOf('=', StringComparison.Ordinal);
        if (separator < 0 || !component.AsSpan(0, separator).Trim().Equals("CN", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var name = Regex.Replace(component[(separator + 1)..], @"\\(.)", "$1", RegexOptions.None, TimeSpan.FromSeconds(1)).Trim();
        return name.Length == 0 ? null : name;
    }

    [GeneratedRegex(@"^\s*[A-Za-z][A-Za-z0-9-]*\s*\\?=", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 1000)]
    private static partial Regex AttributeStart();
}
