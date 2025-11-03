// CliTemplate/Runtime/CommandApp.cs

using Cli.Runtime.Internal;
using System.Text.RegularExpressions;

namespace Cli.Runtime;

public sealed class CommandApp
{
    public static CommandApp Instance;
    private readonly CommandRegistry _registry;

    public CommandApp(CommandRegistry registry, bool fake)
    {
        if(!fake) Instance = this;
        _registry = registry;
    }

    public async Task<int> RunAsync(string[] args, CancellationToken ct = default)
    {
        if (args.Length == 0)
        {
            PrintGlobalHelp();
            return 0;
        }

        var name = args[0];

        // built-in help triggers
        if (IsHelp(name))
        {
            var tail = args.Skip(1).ToArray();
            if (tail.Length == 0) { PrintGlobalHelp(); return 0; }
            if (_registry.TryGet(tail[0], out var hcmd)) { PrintDetailedHelp(hcmd); return 0; }
            Console.Error.WriteLine($"No help found for '{tail[0]}'."); return 1;
        }

        if (!_registry.TryGet(name, out var cmd))
        {
            Console.Error.WriteLine($"Unknown command '{name}'. Type 'help' to list available commands.");
            return 1;
        }

        // parse the rest of args (supports flags and positional)
        var rest = args.Skip(1).ToArray();
        var parsed = ParseArgs(cmd, rest, out var err);
        if (err is not null)
        {
            Console.Error.WriteLine(err);
            PrintUsage(cmd);
            return 2;
        }

        try
        {
            return await cmd.RunAsync(parsed, ct);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Error: {ex.GetType().Name}: {ex.Message}");
            return 99;
        }
    }

    private static bool IsHelp(string s) => s is "help" or "-h" or "--help" or "/?";

    /// <summary>
    /// Enhanced parsing:
    /// - flags: -key value, -key=value, --key value, --key=value
    /// - single-letter flags not supported (keeps it simple)
    /// - falls back to positional mapping using command.Arguments order for any leftover values
    /// </summary>
    private static ParsedArgs ParseArgs(Command cmd, string[] inputs, out string? error)
    {
        error = null;
        var parsed = new ParsedArgs();

        // 1) parse flags into dictionary
        var flags = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        var positionals = new List<string>();

        int i = 0;
        while (i < inputs.Length)
        {
            var token = inputs[i];

            // flag forms: -key / --key or -key=value / --key=value
            if (token.StartsWith("--") || (token.StartsWith("-") && token.Length > 1))
            {
                // remove leading dashes
                var keyVal = token.TrimStart('-');

                if (keyVal.Contains('='))
                {
                    var idx = keyVal.IndexOf('=');
                    var key = keyVal[..idx];
                    var val = keyVal[(idx + 1)..];
                    flags[key] = val;
                    i++;
                }
                else
                {
                    // maybe next token is value (if exists and not another flag)
                    string? val = null;
                    if (i + 1 < inputs.Length && !inputs[i + 1].StartsWith("-"))
                    {
                        val = inputs[i + 1];
                        i += 2;
                    }
                    else
                    {
                        // treat as boolean flag present => set to "true"
                        val = "true";
                        i++;
                    }

                    flags[keyVal] = val;
                }

                continue;
            }

            // otherwise it's a positional argument
            positionals.Add(token);
            i++;
        }

        // 2) fill ParsedArgs using command Argument specs
        var specs = cmd.Arguments;

        // first, map any flag that matches spec.Name or spec.Title (case-insensitive)
        foreach (var spec in specs)
        {
            // prefer flags if provided
            string? found = null;

            // candidate keys to check: Name, Title
            string[] candidates = new[] { spec.Name, spec.Title };

            foreach (var k in candidates)
            {
                if (k is null) continue;
                if (flags.TryGetValue(k, out var v))
                {
                    found = v;
                    break;
                }
            }

            if (found is not null)
            {
                parsed.Set(spec.Name, found);
                continue;
            }

            // if not found in flags, consume from positional list in order
            if (positionals.Count > 0)
            {
                parsed.Set(spec.Name, positionals[0]);
                positionals.RemoveAt(0);
                continue;
            }

            // nothing provided, apply default or check required
            if (spec.DefaultValue is not null)
            {
                parsed.Set(spec.Name, spec.DefaultValue);
                continue;
            }

            if (spec.Required)
            {
                error = $"Missing required argument: {spec.Name}";
                return parsed;
            }

            parsed.Set(spec.Name, null);
        }

        // If there are leftover positionals that weren't consumed, return error
        if (positionals.Count > 0)
        {
            error = $"Too many positional arguments provided: {string.Join(' ', positionals)}";
            return parsed;
        }

        return parsed;
    }

    private static string ExeName() => "";

    private static void PrintGlobalHelp()
    {
        Console.WriteLine($"Usage: {ExeName()} <command> [args]");
        Console.WriteLine();
        Console.WriteLine("Commands:");
        foreach (var c in Instance._registry.All().OrderBy(c => c.Name))
        {
            var tail = string.Join(" ", c.Arguments.Select(a => a.ToString()));
            Console.WriteLine($"  {c.Name,-18} {c.Summary} {(tail.Length > 0 ? $" {tail}" : "")}");
        }
        Console.WriteLine();
        Console.WriteLine($"Use '{ExeName()} help <command>' for detailed help.");
    }

    private static void PrintDetailedHelp(Command cmd)
    {
        Console.WriteLine($"{cmd.Name} — {cmd.Summary}");
        Console.WriteLine();
        PrintUsage(cmd);
        if (cmd.Arguments.Count > 0)
        {
            Console.WriteLine();
            Console.WriteLine("Arguments:");
            foreach (var a in cmd.Arguments)
            {
                var req = a.Required ? "(required)" : "(optional)";
                var def = a.DefaultValue is not null ? $" (default: {a.DefaultValue})" : "";
                Console.WriteLine($"  {a.Name,-12} {a.Description} {req}{def}");
            }
        }
        if (!string.IsNullOrWhiteSpace(cmd.ExtendedHelp))
        {
            Console.WriteLine();
            Console.WriteLine(cmd.ExtendedHelp);
        }
    }

    private static void PrintUsage(Command cmd)
    {
        var usageTail = string.Join(" ", cmd.Arguments.Select(a => a.ToString()));
        Console.WriteLine($"Usage: {ExeName()} {cmd.Name} {usageTail}");
    }
}
