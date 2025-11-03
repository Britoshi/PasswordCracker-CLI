using Cli.Runtime;

namespace Cli.Commands;  

public sealed class EchoCommand : Command
{
    public override string Name => "echo";
    public override string Summary => "Echoes text back.";
    public override IReadOnlyList<Argument> Arguments => new[]
    {
        new Argument("text", "text", "Text to echo", true)
    };

    public override Task<int> RunAsync(ParsedArgs args, CancellationToken ct)
    {
        Console.WriteLine(args["text"]);
        return Task.FromResult(0);
    }
}
