namespace Cli.Runtime;

/// <summary>
/// Describes a single argument for a command. The <see cref="Title"/> is
/// rendered in angle-brackets (e.g., &lt;Title&gt;) in help output.
/// </summary>
public readonly record struct Argument(
    string Name,
    string Title,
    string Description,
    bool Required = false,
    string? DefaultValue = null
)
{
    public override string ToString() => Required ? $"<{Title}>" : $"[{Title}]";
}