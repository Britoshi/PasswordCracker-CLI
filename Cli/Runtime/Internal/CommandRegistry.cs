using Cli.Commands;
using Cli.Runtime;
using System.Reflection;

namespace Cli.Runtime.Internal;

public class CommandRegistry
{
    private readonly Dictionary<string, Command> _byName;

    internal CommandRegistry(Dictionary<string, Command> byName) => _byName = byName;

    public static CommandRegistry BuildFromCurrentAssembly()
    {
        var asm = Assembly.GetExecutingAssembly();

        var commands = asm
            .GetTypes()
            .Where(t => !t.IsAbstract && typeof(Command).IsAssignableFrom(t))
            // 👇 Skip any Command class without a public parameterless ctor
            .Where(t => t.GetConstructor(Type.EmptyTypes) is not null)
            // 👇 Also skip HelpCommand so we can inject it with the registry map
            .Where(t => t.FullName != "Cli.Commands.HelpCommand" &&
                        t.FullName != "CliTemplate.Runtime.Internal.HelpCommand")
            .Select(t => (Command)Activator.CreateInstance(t)!)
            .ToDictionary(c => c.Name, c => c, StringComparer.OrdinalIgnoreCase);

        // 👇 Inject HelpCommand AFTER we have the dictionary
        HelpCommand help = new HelpCommand(commands);
        commands[help.Name] = help;

        return new CommandRegistry(commands);
    }

    public bool TryGet(string name, out Command cmd) => _byName.TryGetValue(name, out cmd!);
    public IEnumerable<Command> All() => _byName.Values.OrderBy(c => c.Name);
}