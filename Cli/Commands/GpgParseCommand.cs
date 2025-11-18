using Cli.Runtime;
using DES_Section;
using GnuPrivacyGuard;
using JetBrains.Annotations;
using System.Text; 

namespace Cli.Commands;

[UsedImplicitly]
public sealed class GpgParseCommand : Command
{
    public override string Name => "gpg-parse";
    public override string Summary => "Parses and processes gpg-formatted packet";

    public override IReadOnlyList<Argument> Arguments => new[]
    {
        // these are "logical names" used by the parser - flags are matched against Name or Title
        new Argument("passphrase", "passphrase", "Passphrase, or the password (required)", true),
        new Argument("path", "path", "Path fo the file you want to parse (required)", true),
        new Argument("o", "o", "Whether it'll output or not", false)
    };

    public override string ExtendedHelp => $"""
                                            Examples:
                                              {Name} -passphrase myPassword -file "C:/Users/.../gpg-text.gpg"
                                              {Name} -passphrase myPassword -file "C:/Users/.../gpg-text.gpg" -o
                                            """;

    private static string? Unquote(string? s)
    {
        if (string.IsNullOrWhiteSpace(s)) return s;
        s = s.Trim();
        if ((s.StartsWith('"') && s.EndsWith('"')) || (s.StartsWith('\'') && s.EndsWith('\'')))
            return s[1..^1];
        return s;
    }
    public override Task<int> RunAsync(ParsedArgs args, CancellationToken ct)
    { 
        string? passphrase = args["passphrase"];
        if(passphrase == null) return Task.FromException<int>(new ArgumentException("Missing -passphrase argument"));
        string? filePath = args["path"];
        if(filePath == null) return Task.FromException<int>(new ArgumentException("Missing -file argument"));
        filePath = Unquote(filePath);
        if(!File.Exists(filePath)) return Task.FromException<int>(new ArgumentException($"File not found: {filePath}")); 
        GPG.LiteralHeader literalHeader = GPG.ParseFromFile_S2K3Des(Encoding.UTF8.GetBytes(passphrase), filePath, TripleDes.DecryptGpg);
        Console.WriteLine(literalHeader.ToString());

        string? output = args["o"];
        
        output = Unquote(output);


        if (output == null)
            return Task.FromResult(0);
        
        // Case 1: -o true → write to same directory as input, using literal filename
        if (string.Equals(output, "true", StringComparison.OrdinalIgnoreCase))
        {
            Console.WriteLine("Outputting to file in source directory...");

            string? directory = Path.GetDirectoryName(filePath);
            if (string.IsNullOrEmpty(directory))
                directory = Directory.GetCurrentDirectory();

            string outputPath = Path.Combine(directory, literalHeader.FileName);

            byte[] content = literalHeader.GetContent();
            File.WriteAllBytes(outputPath, content);

            Console.WriteLine($"Wrote literal content to: {outputPath}");
            return Task.FromResult(0);
        }

        // Case 2: -o <path> → treat as either directory or full file path
        string resolvedOutputPath;
 
        if (Directory.Exists(output) ||
            output.EndsWith(Path.DirectorySeparatorChar) ||
            output.EndsWith(Path.AltDirectorySeparatorChar))
        {
            string dir = output;
            if (!Directory.Exists(dir))
            {
                Directory.CreateDirectory(dir);
            }

            resolvedOutputPath = Path.Combine(dir, literalHeader.FileName);
        }
        else
        { 
            string? dir = Path.GetDirectoryName(output);
            if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
            {
                Directory.CreateDirectory(dir);
            }

            resolvedOutputPath = output;
        }

        byte[] finalContent = literalHeader.GetContent();
        File.WriteAllBytes(resolvedOutputPath, finalContent);
        Console.WriteLine($"Wrote literal content to: {resolvedOutputPath}");

        return Task.FromResult(0);
    }
}