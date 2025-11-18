
using Cli.Runtime;
using System.Text;
using System.Text.RegularExpressions;
using WeCantSpell.Hunspell;
using WinPassProject;

namespace Cli.Commands;

public sealed class PasswordCrackerCommand : Command
{
    public override string Name => "password-cracker";
    public override string Summary => "Crack LM hashes (or process a single LM hash).";
    public override IReadOnlyList<Argument> Arguments => new[]
    {
        // these are "logical names" used by the parser - flags are matched against Name or Title
        new Argument("hash", "hash", "LM hash string or path to file containing hash lines (required)", true),
        new Argument("dict", "dict", "Path to dictionary file (optional). Defaults to pwdict.txt", false, "pwdict.txt"),

    };

    public override string? ExtendedHelp => """
        Examples:
          password-cracker -hash 5D41402ABC4B2A76B9719D911017C592
          password-cracker --hash=hashdump.txt --dict=./pwdict.txt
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
        var hashArg = Unquote(args["hash"]);
        var dictPath = Unquote(args["dict"]) ?? "pwdict.txt";

        if (string.IsNullOrWhiteSpace(hashArg))
        {
            Console.Error.WriteLine("Missing -hash argument. Use 'help password-cracker' for usage.");
            return Task.FromResult(2);
        }

        if (!File.Exists(dictPath))
        {
            Console.Error.WriteLine($"Dictionary file not found: {dictPath}");
            return Task.FromResult(3);
        }

        var dict = File.ReadAllLines(dictPath, Encoding.UTF8)
            .Select(l => l.Trim())
            .Where(l => l.Length > 0)
            .ToArray();

        List<string> hashes;
        try
        {
            hashes = LoadTargetLmHashes(hashArg);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Failed to read hash input: {ex.Message}");
            return Task.FromResult(4);
        }

        var foundPasswords = new List<string>();

        foreach (var h in hashes)
        {
            var result = Crack(h, dict);
            if (result is not null)
            {
                Console.WriteLine($"Found password for {h}: {result}");
                foundPasswords.Add(result);
            }
            else
            {
                Console.WriteLine($"No password found for {h}.");
            }
        }

        if (foundPasswords.Count > 0)
        {
            Console.WriteLine("Summary - Found passwords:");
            foreach (var p in foundPasswords) Console.WriteLine($" - {p}");
        }
        else
        {
            Console.WriteLine("Summary - No passwords found.");
        }

        return Task.FromResult(0);
    }

    // ---------------------------
    // The cracking logic (mostly unchanged, adapted to instance-level methods)
    // ---------------------------

    private string? Crack(string hash, string[] dictionary, bool debugPrint = false)
    {
        bool leetMode = false;
        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);

        string targetHash = hash.ToUpperInvariant();
        string targetHashFirstHalf = targetHash[..(targetHash.Length / 2)];
        string targetHashSecondHalf = targetHash[(targetHash.Length / 2)..];

        var dictUpper = dictionary.Select(s => s.ToUpperInvariant()).ToArray();

        var targetByte = HexToBytes(targetHash);
        var targetByteFirstHalf = targetByte[..8];
        var targetByteSecondHalf = targetByte[8..];

        ParallelOptions pOptions = new() { MaxDegreeOfParallelism = Environment.ProcessorCount };
        var tried = 0;
        var foundFlag = 0;
        string? winner = null;

        Console.WriteLine($"Loaded {dictionary.Length} dictionary entries.");
        Console.WriteLine($"Target hash: {targetHash}");

        Console.WriteLine("Stage 1: raw dictionary...");

        Parallel.ForEach(dictUpper, pOptions, (word, state) =>
        {
            Interlocked.Increment(ref tried);

            if (leetMode)
            {
                foreach (var leetVar in Leet.GetCombination(word, true))
                {
                    if (TryCandidate(leetVar, true))
                    {
                        winner = leetVar;
                        if (Interlocked.Exchange(ref foundFlag, 1) == 0) state.Stop();
                        break;
                    }
                }
            }
            else
            {
                if (TryCandidate(word, true))
                {
                    winner = word;
                    if (Interlocked.Exchange(ref foundFlag, 1) == 0) state.Stop();
                }
            }
        });

        if (winner != null)
        {
            // quick check for <7 char LM behavior
            if (IsLessThanSevenCharacter(targetByte))
            {
                Console.WriteLine("Found candidate under 7 characters (single-half only).");
                return winner;
            }

            List<string> matchDict = dictUpper.Where(s => s.Length >= 7 && s.StartsWith(winner[..7])).ToList();

            // try exact matches by assembling candidate and checking full hash (phase 1 second half)
            foreach (string candidate in matchDict)
            {
                var (attempt, word) = TryWord(candidate, false);
                if (attempt) return word;
            }

            // Phase 2 - optional: use spell checker (user's en_US aff/dic); skip if not present
            var baseDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");
            var aff = Path.Combine(baseDir, "en_US.aff");
            var dic = Path.Combine(baseDir, "en_US.dic");

            if (File.Exists(aff) && File.Exists(dic))
            {
                try
                {
                    WordList spellCheckDict = WordList.CreateFromFiles(dic, aff);
                    foreach (string candidate in matchDict)
                    {
                        if (!spellCheckDict.Check(candidate))
                        {
                            foreach (string suggestion in spellCheckDict.Suggest(candidate).Take(10))
                            {
                                var (attempt, word) = TryWord(suggestion, false);
                                if (attempt) return word;
                            }
                        }
                    }
                }
                catch
                {
                    // ignore spell-check failures
                }
            }

            // Phase 3 numeric suffix brute force (up to 9999)
            foreach (string cand in matchDict)
            {
                for (var i = 0; i < 10_000; i++)
                {
                    var tryCandidate = cand + i.ToString();
                    var (attempt, word) = TryWord(tryCandidate, false);
                    if (attempt) return word;
                }
            }

            // if still not found, offer manual prompt (only in interactive consoles)
            if (Console.IsInputRedirected == false)
            {
                Console.WriteLine("No exact second-half match found. You may manually try candidates (press Enter to skip).");
                Console.Write($"Enter candidate starting with '{winner[..7]}' (or blank to skip): ");
                var input = Console.ReadLine()?.ToUpperInvariant();
                if (!string.IsNullOrEmpty(input) && input.Length >= 7 && input[..7] == winner[..7])
                {
                    var (attempt, word) = TryWord(input, false);
                    if (attempt) return word;
                }
            }
        }

        Console.WriteLine($"Failed to find password for {hash}. You may re-run with different dictionary or enable leet by re-running.");
        return null;

        // ---------- local helpers ----------
        (bool attempt, string word) TryWord(string candidate, bool firstHalf)
        {
            if (leetMode)
            {
                foreach (var leet in Leet.GetCombination(candidate))
                {
                    if (TryCandidate(leet, firstHalf)) return (true, leet);
                }
            }
            return (TryCandidate(candidate, firstHalf), candidate);
        }

        bool TryCandidate(string candidate, bool firstHalf)
        {
            if (candidate.Length > 14)
            {
                if (debugPrint) Console.WriteLine("ERROR: Candidate length must be less than 15 characters.");
                return false;
            }

            try
            {
                byte[] bytes = LanManager.Hash(candidate, firstHalf); // your LanManager call
                string hex = Convert.ToHexString(bytes);

                if ((firstHalf ? targetHashFirstHalf : targetHashSecondHalf) == hex)
                    return true;
            }
            catch (Exception ex)
            {
                if (debugPrint) Console.WriteLine($"ERROR: '{candidate}' -> {ex.GetType().Name}: {ex.Message}");
            }

            return false;
        }
    }

    // Helper: accept either a file path or a single colon-delimited LM line
    private static List<string> LoadTargetLmHashes(string source)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        if (File.Exists(source))
        {
            foreach (var raw in File.ReadAllLines(source, Encoding.UTF8))
            {
                if (string.IsNullOrWhiteSpace(raw)) continue;
                var parts = raw.Split(':');
                if (parts.Length >= 3 && IsHex(parts[2]) && parts[2].Length == 32)
                {
                    set.Add(parts[2].ToUpperInvariant());
                    continue;
                }
                // also try to find any 32-hex substring in the line
                var match = Regex.Match(raw, @"\b([A-Fa-f0-9]{32})\b");
                if (match.Success) set.Add(match.Value.ToUpperInvariant());
            }
        }
        else
        {
            // maybe passed a single LM hash or a single colon-delimited token
            var tokens = source.Trim().Split(':');
            string s = tokens.Length >= 3 ? tokens[2] : source;
            s = s.Replace("-", "").Replace(":", "").Trim();
            if (IsHex(s) && s.Length == 32) set.Add(s.ToUpperInvariant());
            else throw new ArgumentException("Provided hash argument is not a valid 32-hex LM hash and is not a readable file path.");
        }

        return set.Select(h => h.ToUpperInvariant()).ToList();
    }

    private static bool IsHex(string s) => !string.IsNullOrEmpty(s) && s.All(c => Uri.IsHexDigit(c));

    private static byte[] HexToBytes(string hex)
    {
        hex = hex.Replace(":", "").Replace("-", "");
        if (hex.Length % 2 != 0) throw new ArgumentException("Hex length must be even");
        var bytes = new byte[hex.Length / 2];
        for (int i = 0; i < bytes.Length; i++)
            bytes[i] = Convert.ToByte(hex.Substring(i * 2, 2), 16);
        return bytes;
    }

    private static bool IsLessThanSevenCharacter(byte[] data)
    {
        if (data.Length != 16) throw new Exception("Lan Bytes must be 16 bytes!");
        // Known LM empty-second-half sentinel: AAD3B435B51404EE (in hex, little-endian check needed)
        var empty = new byte[] { 0xAA, 0xD3, 0xB4, 0x35, 0xB5, 0x14, 0x04, 0xEE };
        // compare second half
        return data.Skip(8).Take(8).SequenceEqual(empty);
    }
}
