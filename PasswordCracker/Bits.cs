namespace DES_Section;

using System;
using System.Collections;
using System.Collections.Generic;
using System.Linq;

public readonly struct Bits : IEquatable<Bits>, IEnumerable<bool>, IReadOnlyList<bool>
{
	// Internal storage: MSB -> LSB (index 0 is MSB, index ^1 is LSB)
	private readonly bool[] _data;
	public bool[] Data => _data;

	// ---- Core shape ----
	public int Length => _data?.Length ?? 0;
	public int Count => Length;

	// Public indexer is the OPPOSITE of internal storage (LSB-first to caller)
	// this[0] == least-significant bit, this[Length-1] == most-significant bit
	public bool this[int index]
	{
		get
		{
			if ((uint)index >= (uint)Length)
				throw new ArgumentOutOfRangeException(nameof(index));
			return _data[^(index + 1)];
		}
	}

	// ---- Constructors ----

	// From a single byte (8 bits, MSB -> LSB)
	public Bits(byte value)
	{
		_data = new bool[8];
		for (int i = 0; i < 8; i++)
			_data[i] = ((value >> (7 - i)) & 1) != 0;
	}

	// From Bytes (assumes Bytes exposes byte-wise content)
	public Bits(Bytes bytes)
	{
		if (bytes.Length == 0)
		{
			_data = Array.Empty<bool>();
			return;
		}

		int n = bytes.Length * 8;
		var tmp = new bool[n];

		for (int i = 0; i < bytes.Length; i++)
		{
			byte b = bytes[i];
			for (int bit = 0; bit < 8; bit++)
				tmp[i * 8 + bit] = ((b >> (7 - bit)) & 1) != 0; // MSB->LSB
		}

		_data = tmp;
	}

	public Bits[] NSplit(int splitBitSize)
	{
		if (splitBitSize <= 0)
			throw new ArgumentOutOfRangeException(nameof(splitBitSize));
		if (Length == 0)
			return [];

		int count = (Length + splitBitSize - 1) / splitBitSize;
		var result = new Bits[count];

		for (int i = 0; i < count; i++)
		{
			int start = i * splitBitSize;
			int len = Math.Min(splitBitSize, Length - start);

			// Grab a slice in PUBLIC (LSB-first) indexing, then rebuild as new Bits
			var slice = new bool[len];
			for (int j = 0; j < len; j++)
				slice[j] = this[start + j];

			// cast rebuilds correctly into internal MSB->LSB
			result[count - 1 - i] = (Bits)slice;
		}

		return result;
	}

	// From explicit bit array interpreted as MSB->LSB (0 is MSB)
	public Bits(bool[] msbToLsb)
	{
		_data = msbToLsb is null
			? throw new ArgumentNullException(nameof(msbToLsb))
			: (msbToLsb.Length == 0 ? Array.Empty<bool>() : (bool[])msbToLsb.Clone());
	}

	// From int with explicit bit length; stored as MSB->LSB
	public Bits(int value, int bitLength)
	{
		if (bitLength <= 0 || bitLength > 32)
			throw new ArgumentOutOfRangeException(nameof(bitLength));

		_data = new bool[bitLength];
		for (int i = 0; i < bitLength; i++)
			_data[i] = ((value >> (bitLength - 1 - i)) & 1) != 0;
	}

	// From long with explicit bit length; stored as MSB->LSB
	public Bits(long value, int bitLength)
	{
		if (bitLength <= 0 || bitLength > 64)
			throw new ArgumentOutOfRangeException(nameof(bitLength));

		_data = new bool[bitLength];
		for (int i = 0; i < bitLength; i++)
			_data[i] = ((value >> (bitLength - 1 - i)) & 1L) != 0;
	}

	// ---- Operators (only the two you asked for) ----

	// XOR: lengths must match
	public static Bits operator ^(Bits a, Bits b)
	{
		if (a.Length != b.Length)
			throw new ArgumentException("Bit lengths must match for XOR.");

		int n = a.Length;
		if (n == 0)
			return a;

		var dst = new bool[n];
		for (int i = 0; i < n; i++)
			dst[i] = a._data[i] ^ b._data[i]; // MSB->LSB position-wise

		return new Bits(dst);
	}

	// Concatenate (a + b): a's MSB..LSB followed by b's MSB..LSB
	// Indexer remains LSB-first to the caller.
	public static Bits operator +(Bits a, Bits b)
	{
		if (a.Length == 0)
			return b;
		if (b.Length == 0)
			return a;

		var dst = new bool[a.Length + b.Length];
		Array.Copy(a._data, 0, dst, 0, a.Length);
		Array.Copy(b._data, 0, dst, a.Length, b.Length);
		return new Bits(dst);
	}

	// ---- Equality / Hashing ----

	public bool Equals(Bits other)
	{
		if (Length != other.Length)
			return false;

		for (int i = 0; i < Length; i++)
			if (_data[i] != other._data[i])
				return false;

		return true;
	}

	public override bool Equals(object? obj) => obj is Bits b && Equals(b);

	public override int GetHashCode()
	{
		// Simple rolling hash over bits to avoid forcing ToString()
		unchecked
		{
			int h = 17;
			for (int i = 0; i < Length; i++)
				h = h * 31 + (_data[i] ? 1 : 0);
			return HashCode.Combine(Length, h);
		}
	}

	public static bool operator ==(Bits a, Bits b) => a.Equals(b);
	public static bool operator !=(Bits a, Bits b) => !a.Equals(b);

	// ---- Enumerables ----

	// Enumerate in the PUBLIC (LSB-first) view to match indexer semantics.
	public IEnumerator<bool> GetEnumerator()
	{
		for (int i = 0; i < Length; i++)
			yield return this[i]; // LSB-first outwardly
	}

	IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();

	// ---- Conversions / Utilities (explicit) ----

	// Treat this[i] as bit 2^i (LSB-first to caller).
	public UInt128 ToInt()
	{
		UInt128 acc = 0;
		for (int i = 0; i < Length; i++)
		{
			if (this[i]) // LSB-first
				acc += (UInt128)((UInt128)1 << i);
		}
		return acc;
	}

	public Bytes ToBytes()
	{
		// Pack to bytes as MSB->LSB per byte, left-aligned to the vector's MSB.
		// Example: _data[0..7] -> one byte: bit0 is MSB, bit7 is LSB.
		if (Length == 0)
			return new Bytes(Array.Empty<byte>());

		int byteLen = (Length + 7) / 8;
		var arr = new byte[byteLen];

		for (int bit = 0; bit < Length; bit++)
		{
			// Internal is MSB->LSB overall; map absolute bit to byte/bit-in-byte
			int abs = bit;              // 0..Length-1 (MSB..LSB)
			int by = abs / 8;           // which byte (from the left)
			int inByte = abs % 8;       // 0..7 (MSB..LSB within the byte)
			if (_data[abs])
				arr[by] |= (byte)(1 << (7 - inByte));
		}

		return new Bytes(arr);
	}

	// Binary string: if < 8 bits, print full length; otherwise group into chunks of 8 (MSB->LSB).
	public override string ToString()
	{
		if (Length == 0)
			return "0";

		// Build MSB->LSB string from internal storage
		var chars = new char[Length];
		for (int i = 0; i < Length; i++)
			chars[i] = _data[i] ? '1' : '0';

		string binary = new string(chars);

		if (Length < 8)
		{
			// Print exactly the length
			return binary;
		}
		else
		{
			// Split into chunks of 8 for readability
			int fullBytes = Length / 8;
			int remainder = Length % 8;

			var parts = new List<string>();
			if (remainder > 0)
				parts.Add(binary.Substring(0, remainder));

			for (int i = 0; i < fullBytes; i++)
				parts.Add(binary.Substring(remainder + i * 8, 8));

			return string.Join(" ", parts);
		}
	}

	// ---- Explicit casts (kept simple) ----

	public static explicit operator bool[](Bits bits)
	{
		// Return in PUBLIC order (LSB-first), as requested behavior for indexer.
		var arr = new bool[bits.Length];
		for (int i = 0; i < bits.Length; i++)
			arr[i] = bits[i];
		return arr;
	}

	public static explicit operator Bits(bool[] lsbFirst)
	{
		// The incoming array is interpreted as LSB-first from caller.
		// Convert to internal MSB->LSB.
		if (lsbFirst is null)
			throw new ArgumentNullException(nameof(lsbFirst));
		if (lsbFirst.Length == 0)
			return new Bits(Array.Empty<bool>());

		var msbToLsb = new bool[lsbFirst.Length];
		for (int i = 0; i < lsbFirst.Length; i++)
			msbToLsb[^(i + 1)] = lsbFirst[i];

		return new Bits(msbToLsb);
	}

	public static explicit operator Bits(int value) => new Bits(value, 32);
	public static explicit operator Bits(long value) => new Bits(value, 64);

	public static explicit operator int(Bits bits)
	{
		// Truncate silently to 32 bits of this[i] (LSB-first)
		int n = Math.Min(32, bits.Length);
		int v = 0;
		for (int i = 0; i < n; i++)
			if (bits[i])
				v |= (1 << i);
		return v;
	}

	public static explicit operator long(Bits bits)
	{
		int n = Math.Min(64, bits.Length);
		long v = 0;
		for (int i = 0; i < n; i++)
			if (bits[i])
				v |= (1L << i);
		return v;
	}

	public Bits ShiftLeft(int amount)
	{
		if (Length == 0) return this;
		if (amount <= 0) return this;
		if (amount >= Length) return new Bits(new bool[Length]);

		var arr = new bool[Length];
		for (int i = amount; i < Length; i++)
			arr[i] = this[i - amount];
		return (Bits)arr;
	}

	public Bits ShiftRight(int amount)
	{
		if (Length == 0) return this;
		if (amount <= 0) return this;
		if (amount >= Length) return new Bits(new bool[Length]);

		var arr = new bool[Length];
		for (int i = 0; i < Length - amount; i++)
			arr[i] = this[i + amount];
		return (Bits)arr;
	}

	public static Bits operator <<(Bits b, int amount) => b.ShiftLeft(amount);
	public static Bits operator >>(Bits b, int amount) => b.ShiftRight(amount);
}
