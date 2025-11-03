namespace DES_Section;

using System;
using System.Buffers;
using System.Collections;
using System.Collections.Generic;
using System.Linq;
using System.Text;

public enum ShiftDefinition
{
    Index,
    Bit
}

public enum ToStringConfiguration
{
    String,
    Binary,
    LinearHex,
    BlockFive,
    BlockTen
}

public readonly struct Bytes : IEquatable<Bytes>, IEnumerable<byte>, IReadOnlyList<byte>
{
    public static ShiftDefinition ShiftDefinition = ShiftDefinition.Index;
    public static ToStringConfiguration ToStringConfiguration = ToStringConfiguration.String;

    private readonly byte[] _data;

    // Keep the struct immutable: copy inbound array to prevent outside mutation.
    public Bytes(byte[] data)
    {
        if (data is null) throw new ArgumentNullException(nameof(data));

        _data = (byte[])data.Clone();
    }

    public Bytes(string message)
    {
        if (message is null) throw new ArgumentNullException(nameof(message));

        _data = Encoding.UTF8.GetBytes(message);
    }

    private Bytes(int[] toArray)
    {
        if (toArray is null) throw new ArgumentNullException(nameof(toArray));

        _data = toArray.Select(x => (byte)x).ToArray();
    }

    // ---- Implicit conversions (interchangeable feel) ----
    public static implicit operator Bytes(byte[] data) => new(data);

    public static implicit operator byte[](Bytes b) => (byte[])b._data.Clone();

    public static implicit operator Bytes(int[] data) => new(data);

    public static implicit operator int[](Bytes b) => b._data.Select(x => (int)x).ToArray();

    public static implicit operator Bytes(string data) => new(data);

    // ---- Basic list-like surface ----
    public int Count => _data.Length;
    public int Length => _data.Length; // convenience alias
    public byte this[int index] => _data[index];

    public ReadOnlySpan<byte> AsSpan() => _data;

    // ---- Operators ----
    public static Bytes operator ^(Bytes left, Bytes right)
    {
        if (left._data.Length != right._data.Length)
            throw new ArgumentException("Blocks must be same length");

        var r = new byte[left._data.Length];
        for (int i = 0; i < r.Length; i++)
            r[i] = (byte)(left._data[i] ^ right._data[i]);

        return new Bytes(r);
    }

    public override string ToString()
    {
        return ToStringConfiguration switch
        {
            ToStringConfiguration.String => Encoding.UTF8.GetString(_data), // interpret bytes as UTF-8 text
            ToStringConfiguration.LinearHex => string.Join(" ", _data.Select(b => b.ToString("X2"))),
            ToStringConfiguration.Binary => string.Join(" ", _data.Select(b => Convert.ToString(b, 2).PadLeft(8, '0'))),
            ToStringConfiguration.BlockFive => FormatHexBlocks(_data, 5),
            ToStringConfiguration.BlockTen => FormatHexBlocks(_data, 10),
            _ => string.Join(" ", _data.Select(b => b.ToString("X2")))
        };
    }

    private static string FormatHexBlocks(byte[] data, int blockSize)
    {
        if (data.Length == 0) return string.Empty;

        var sb = new StringBuilder();

        for (int i = 0; i < data.Length; i++)
        {
            sb.Append(data[i].ToString("X2"));

            // space after byte, unless it's the last in the block
            if ((i + 1) % blockSize != 0 && i != data.Length - 1)
                sb.Append(' ');

            // newline after each block
            if ((i + 1) % blockSize == 0 && i != data.Length - 1)
                sb.AppendLine();
        }

        return sb.ToString();
    }

    // Circular left/right bit-shift across the whole block (or index shift)
    public static Bytes operator <<(Bytes self, int amount) =>
        ShiftDefinition switch
        {
            ShiftDefinition.Bit => self.RotateLeft(amount),
            ShiftDefinition.Index => self.ShiftIndexLeft(amount),
            _ => throw new InvalidOperationException("Invalid ShiftDefinition")
        };

    public static Bytes operator >> (Bytes self, int amount) =>
        ShiftDefinition switch
        {
            ShiftDefinition.Bit => self.RotateRight(amount),
            ShiftDefinition.Index => self.ShiftIndexRight(amount),
            _ => throw new InvalidOperationException("Invalid ShiftDefinition")
        };

    // ---- Equality ----
    public bool Equals(Bytes other) => _data.AsSpan().SequenceEqual(other._data);

    public override bool Equals(object? obj) => obj is Bytes b && Equals(b);

    // Content-based hash (stable across runs)
    public override int GetHashCode()
    {
        var hc = new HashCode();
        hc.AddBytes(_data);
        return hc.ToHashCode();
    }

    public static bool operator ==(Bytes a, Bytes b) => a.Equals(b);

    public static bool operator ==(Bytes a, byte[] b) => a.Equals(new Bytes(b));

    public static bool operator ==(byte[] b, Bytes a) => a.Equals(new Bytes(b));

    public static bool operator !=(Bytes a, Bytes b) => !a.Equals(b);

    public static bool operator !=(Bytes a, byte[] b) => !a.Equals(new Bytes(b));

    public static bool operator !=(byte[] b, Bytes a) => !a.Equals(new Bytes(b));

    public static Bytes operator +(Bytes left, Bytes right)
    {
        var combined = new byte[left._data.Length + right._data.Length];
        Buffer.BlockCopy(left._data, 0, combined, 0, left._data.Length);
        Buffer.BlockCopy(right._data, 0, combined, left._data.Length, right._data.Length);
        return new Bytes(combined);
    }

    // ---- Enumeration ----
    public IEnumerator<byte> GetEnumerator() => ((IEnumerable<byte>)_data).GetEnumerator();

    IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();

    // ---- Utilities ----
    public byte[] ToArray() => (byte[])_data.Clone();

    private Bytes ShiftIndexLeft(int amount)
    {
        if (amount <= 0) return this;
        if (amount >= _data.Length) return new Bytes(Array.Empty<byte>());

        var list = _data.ToList();
        list.RemoveRange(0, amount);
        return new Bytes(list.ToArray());
    }

    private Bytes ShiftIndexRight(int amount)
    {
        if (amount <= 0) return this;
        if (amount >= _data.Length) return new Bytes(Array.Empty<byte>());

        var list = _data.ToList();
        list.RemoveRange(list.Count - amount, amount);
        return new Bytes(list.ToArray());
    }

    public Bits ToBits()
    {
        // Each byte expanded to 8 bits
        if (_data.Length == 0) return new Bits(Array.Empty<byte>());

        var copy = ToArray(); // safe copy of the byte sequence
        return new Bits(copy);
    }

    private Bytes RotateLeft(int bits)
    {
        if (bits == 0 || _data.Length == 0) return this;

        int totalBits = _data.Length * 8;
        bits = ((bits % totalBits) + totalBits) % totalBits;

        var r = new byte[_data.Length];
        int byteShift = bits / 8;
        int bitShift = bits % 8;

        for (int i = 0; i < _data.Length; i++)
        {
            int src0 = (i - byteShift + _data.Length) % _data.Length;
            int src1 = (src0 - 1 + _data.Length) % _data.Length;

            int v = (_data[src0] << bitShift) & 0xFF;
            if (bitShift != 0) v |= _data[src1] >> (8 - bitShift);

            r[i] = (byte)v;
        }

        return new Bytes(r);
    }

    private Bytes RotateRight(int bits) => RotateLeft(_data.Length * 8 - bits);

    public Bytes[] NSplit(int splitSize = 64)
    {
        var splitArr = DesUtility.NSplit(_data, splitSize);
        return splitArr.Select(arr => (Bytes)arr).ToArray();
    }

    public static Bytes Filled(byte value, uint count)
    {
        if (count == 0) return new Bytes(Array.Empty<byte>());

        var data = new byte[count];
        for (int i = 0; i < data.Length; i++)
            data[i] = value;
        return new Bytes(data);
    }

    public static Bytes Ones(uint count)
    {
        if (count == 0) return new Bytes(Array.Empty<byte>());

        var data = new byte[count];
        for (int i = 0; i < data.Length; i++)
            data[i] = 0xFF;
        return new Bytes(data);
    }

    public static Bytes Zeros(uint count)
    {
        if (count == 0) return new Bytes(Array.Empty<byte>());

        var data = new byte[count];
        for (int i = 0; i < data.Length; i++)
            data[i] = 0x00;
        return new Bytes(data);
    }
}