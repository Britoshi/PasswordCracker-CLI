namespace Cli.Runtime;

public sealed class ParsedArgs
{
    private readonly Dictionary<string, string?> _values = new(StringComparer.OrdinalIgnoreCase);

    public string? this[string name] => _values.TryGetValue(name, out var v) ? v : null;

    internal void Set(string name, string? value) => _values[name] = value;
    public bool Has(string name) => _values.ContainsKey(name);
}