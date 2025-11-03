using Cli.Runtime;
using Cli.Runtime.Internal; 

namespace Cli.Commands;

/// <summary>
/// Built-in help command. It’s auto-registered and uses the live registry.
/// </summary>
internal sealed class HelpCommand(IReadOnlyDictionary<string, Command> commands) : Command
{
    private readonly IReadOnlyDictionary<string, Command> commands = new Dictionary<string, Command>(commands, StringComparer.OrdinalIgnoreCase);

    public override string Name => "help";
    public override string Summary => "Show help for all commands or a specific command.";

    public override IReadOnlyList<Argument> Arguments => new[]
    {
        new Argument("command", "command", "Command to show help for", false, null)
    };

    public override Task<int> RunAsync(ParsedArgs args, CancellationToken ct)
    {
        var app = new CommandApp(new CommandRegistryShim(commands), true);
        var tail = args["command"] is { } c ? new[] { c } : Array.Empty<string>();
        return app.RunAsync(["help", .. tail], ct);
    }

    private sealed class CommandRegistryShim : CommandRegistry
    {
        private readonly Dictionary<string, Command> byName;

        internal CommandRegistryShim(IReadOnlyDictionary<string, Command> byName)
            : base(new Dictionary<string, Command>()) // unused base
        {
            this.byName = new Dictionary<string, Command>(byName, StringComparer.OrdinalIgnoreCase);
        }

        public new bool TryGet(string name, out Command cmd) => byName.TryGetValue(name, out cmd!);
        public new IEnumerable<Command> All() => byName.Values.OrderBy(c => c.Name);
    }
}