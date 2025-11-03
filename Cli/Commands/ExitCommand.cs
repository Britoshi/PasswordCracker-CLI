using Cli.Runtime;

namespace Cli.Commands;

public sealed class ExitCommand : Command
{
    public override string Name => "exit";
    public override string Summary => "Exit the application.";
    public override IReadOnlyList<Argument> Arguments => Array.Empty<Argument>();

    public override Task<int> RunAsync(ParsedArgs args, CancellationToken ct)
    {
        Console.WriteLine("Use 'exit' at the prompt to close the app.");
        return Task.FromResult(0);
    }
}