using System.Text; 

namespace WinPassProject;

public static class Leet
{
    private static readonly Dictionary<char, char[]> MAP = new()
    {
        ['A'] = ['@', '4'],
        ['E'] = ['3'],
        ['I'] = ['1', '!'],
        ['O'] = ['0'],
        ['S'] = ['5', '$'],
        ['T'] = ['7'],
        ['L'] = ['1', '|'],
        ['B'] = ['8'],
        ['G'] = ['9'],
        ['Z'] = ['2']
    };

    /// <summary>
    /// Generate all unique l33t variants.
    /// It bit masking to select the combinations.
    /// <returns> List unique l33t variants of the input string. </returns>
    /// </summary>
    public static List<string> GetCombination(string input, 
        bool includeOriginal = false, //only two cases really.
        int maxVariants = 100_000 //realistically no one will need more than 100k variants or like hit this honestly.
    )
    {
        input = input.ToUpperInvariant(); //Not really needed butttt just incase.
        var results = new List<string>();
        if (string.IsNullOrEmpty(input)) return results;

        char[] keysInWord = MAP.Keys
            .Where(k => input.IndexOf(k) >= 0)
            .OrderBy(c => c)
            .ToArray();

        var seen = new HashSet<string>(StringComparer.Ordinal);

        if (includeOriginal)
        {
            if (seen.Add(input)) results.Add(input);
            if (results.Count >= maxVariants) return results;
        }

        int n = keysInWord.Length;
        if (n == 0) return results;

        // Iterate all non-empty subsets of keys via bitmasks: 1 .. (1<<n)-1
        // this will do permutations we learned but stupid fast since the possibilities are really us 
        // shoving the bit mask++, then it'll iterate through 01, 10, 11, etc.
        for (var mask = 1; mask < (1 << n); mask++)
        {
            // Build the selected keys list
            var selected = new List<(char key, char[] options)>(n);

            for (var i = 0; i < n; i++)
            {
                if ((mask & (1 << i)) != 0) //get the given mask index and add that.
                    selected.Add((keysInWord[i], MAP[keysInWord[i]]));
            }

            //iterate the cartesian product. So like [a, b] x [c, d] = [ac, ad, bc, bd]
            
            //Count will be the number of each options available for the given key. So A: 2, E: 1, etc.
            int[] counts = selected.Select(item => item.options.Length).ToArray();
            var indexes = new int[selected.Count]; // all zeros initially

            bool done = selected.Count == 0;

            //The loop exists because there are (potential) multiple choices for a given Key.
            while (!done)
            {
                // Build the choice map. A version.
                var choiceMap = new Dictionary<char, char>(selected.Count);
                for (var i = 0; i < selected.Count; i++)
                    //key will never change. Indexes[i] will change. 
                    choiceMap[selected[i].key] = selected[i].options[indexes[i]];
                
                string leet = ApplyChoiceMap(input, choiceMap);
                if (seen.Add(leet))
                {
                    results.Add(leet);
                    if (results.Count >= maxVariants) return results; //Just in case.
                }

                // Increment odometer, so this is for stuff like A: @, 4
                for (int pos = 0; pos < indexes.Length; pos++)
                {
                    //We're moving to the next index of the given key.
                    indexes[pos]++;
                    //Don't be finished if we're not. Go back to while loop.
                    if (indexes[pos] < counts[pos]) break;

                    indexes[pos] = 0;
                    //Were done.
                    if (pos == indexes.Length - 1) { done = true; }
                }
            }
        }

        return results;
    }

    //Probably won't use this. but it's there just in case. 
    public static string ToLeet(string input)
    {
        input = input.ToUpperInvariant();
        if (string.IsNullOrEmpty(input)) return input;

        var sb = new StringBuilder(input.Length);

        foreach (var ch in input)
        {
            if (MAP.TryGetValue(ch, out var opts) && opts.Length > 0)
                sb.Append(opts[0]);
            else
                sb.Append(ch);
        }

        return sb.ToString();
    } 
    /// Apply a specific char->char replacement map. 
    private static string ApplyChoiceMap(string input, Dictionary<char, char> choiceMap)
    {
        StringBuilder sb = new(input.Length);
        foreach (char ch in input)
            sb.Append(choiceMap.TryGetValue(ch, out var sub) ? sub : ch);
        return sb.ToString();
    }
}