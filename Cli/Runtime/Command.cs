namespace Cli.Runtime;

/// <summary>Abstract base for all commands.</summary>
public abstract class Command
{
    /// <summary>Unique command name (e.g., "greet").</summary>
    public abstract string Name { get; }

    /// <summary>One-line summary for help listings.</summary>
    public abstract string Summary { get; }

    /// <summary>Positional/flag arguments metadata.</summary>
    public abstract IReadOnlyList<Argument> Arguments { get; }

    /// <summary>Longer help text shown by "help &lt;command&gt;".</summary>
    public virtual string? ExtendedHelp => null;

    /// <summary>Command implementation.</summary>
    public abstract Task<int> RunAsync(ParsedArgs args, CancellationToken ct);
}