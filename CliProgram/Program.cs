using Cli.Runtime;
using Cli.Runtime.Internal;
using DES_Section;
using GnuPrivacyGuard;
using System.Security.Cryptography;
using System.Text;
using WinPassProject; 

Console.Title = "CLI Template Console";

CommandRegistry registry = CommandRegistry.BuildFromCurrentAssembly();
CommandApp app = new CommandApp(registry, false);

Console.WriteLine("=== CLI Console ===");
Console.WriteLine("Type 'help' to see available commands. Type 'exit' to quit.");
Console.WriteLine();

while (true)
{
    Console.Write("> ");
    var input = Console.ReadLine();
    if (string.IsNullOrWhiteSpace(input))
        continue;

    // Split input into tokens
    var parts = input.Split(' ', StringSplitOptions.RemoveEmptyEntries);
    var cmd = parts[0];
    var arguments = parts.Skip(1).ToArray();

    // Graceful exit
    if (cmd.Equals("exit", StringComparison.InvariantCultureIgnoreCase))
    {
        Console.WriteLine("Exiting...");
        break;
    }

    await app.RunAsync([cmd, .. arguments]);
}


static void print(params object[] args)
{
    StringBuilder sb = new StringBuilder();
    foreach (var arg in args) sb.Append(arg);
    Console.WriteLine(sb.ToString());
}
static void assert(bool condition, string message = "Assertion failed.")
{
    if (!condition) throw new Exception(message);
}