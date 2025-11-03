using System.Text;

namespace DES_Section
{
	internal static class DesUtility
	{
		#region Constants & Tables (DES Spec)

		/// <summary>
		/// Initial permutation (IP), 0-based indices, 64 → 64.
		/// </summary>
		internal static readonly int[] IP0 =
		[
			57, 49, 41, 33, 25, 17, 9, 1,
			59, 51, 43, 35, 27, 19, 11, 3,
			61, 53, 45, 37, 29, 21, 13, 5,
			63, 55, 47, 39, 31, 23, 15, 7,
			56, 48, 40, 32, 24, 16, 8, 0,
			58, 50, 42, 34, 26, 18, 10, 2,
			60, 52, 44, 36, 28, 20, 12, 4,
			62, 54, 46, 38, 30, 22, 14, 6
		];

		/// <summary>
		/// Final permutation (IP⁻¹), 0-based indices, 64 → 64.
		/// </summary>
		internal static readonly int[] IP_INV0 =
		[
			39, 7, 47, 15, 55, 23, 63, 31,
			38, 6, 46, 14, 54, 22, 62, 30,
			37, 5, 45, 13, 53, 21, 61, 29,
			36, 4, 44, 12, 52, 20, 60, 28,
			35, 3, 43, 11, 51, 19, 59, 27,
			34, 2, 42, 10, 50, 18, 58, 26,
			33, 1, 41, 9, 49, 17, 57, 25,
			32, 0, 40, 8, 48, 16, 56, 24
		];

		/// <summary>
		/// S-boxes S1..S8. Each S-box is a 4×16 table indexed by (row, col).
		/// Row is formed from outer bits b5 and b0; column from inner bits b4..b1.
		/// </summary>
		internal static readonly int[][][] S_BOXES =
		[
			new int[][]
			{
				[14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7],
				[0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8],
				[4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0],
				[15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13]
			},
			new int[][]
			{
				[15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10],
				[3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5],
				[0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15],
				[13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9]
			},
			new int[][]
			{
				[10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8],
				[13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1],
				[13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7],
				[1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12]
			},
			new int[][]
			{
				[7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15],
				[13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9],
				[10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4],
				[3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14]
			},
			new int[][]
			{
				[2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9],
				[14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6],
				[4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14],
				[11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3]
			},
			new int[][]
			{
				[12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11],
				[10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8],
				[9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6],
				[4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13]
			},
			new int[][]
			{
				[4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1],
				[13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6],
				[1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2],
				[6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12]
			},
			new int[][]
			{
				[13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7],
				[1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2],
				[7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8],
				[2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11]
			}
		];

		/// <summary>
		/// Initial permutation (IP) in 1-based, MSB-first form (64 → 64). Kept for parity with many textbooks.
		/// </summary>
		internal static readonly int[] INIT_PERM =
		[
			58, 50, 42, 34, 26, 18, 10, 2,
			60, 52, 44, 36, 28, 20, 12, 4,
			62, 54, 46, 38, 30, 22, 14, 6,
			64, 56, 48, 40, 32, 24, 16, 8,
			57, 49, 41, 33, 25, 17, 9, 1,
			59, 51, 43, 35, 27, 19, 11, 3,
			61, 53, 45, 37, 29, 21, 13, 5,
			63, 55, 47, 39, 31, 23, 15, 7
		];

		/// <summary>
		/// PC-1 (Permuted Choice 1), 1-based, MSB-first, 64 → 56 (parity dropped).
		/// </summary>
		private static readonly int[] KEY_PERMUTATION1 =
		[
			57, 49, 41, 33, 25, 17, 9,
			1, 58, 50, 42, 34, 26, 18,
			10, 2, 59, 51, 43, 35, 27,
			19, 11, 3, 60, 52, 44, 36,
			63, 55, 47, 39, 31, 23, 15,
			7, 62, 54, 46, 38, 30, 22,
			14, 6, 61, 53, 45, 37, 29,
			21, 13, 5, 28, 20, 12, 4
		];

		/// <summary>
		/// PC-2 (Permuted Choice 2), 1-based, MSB-first, 56 → 48 (subkey extraction).
		/// </summary>
		private static readonly int[] KEY_PERMUTATION2 =
		[
			14, 17, 11, 24, 1, 5,
			3, 28, 15, 6, 21, 10,
			23, 19, 12, 4, 26, 8,
			16, 7, 27, 20, 13, 2,
			41, 52, 31, 37, 47, 55,
			30, 40, 51, 45, 33, 48,
			44, 49, 39, 56, 34, 53,
			46, 42, 50, 36, 29, 32
		];

		/// <summary>
		/// Key left-rotations per round for C and D, 28-bit halves (rounds 1..16).
		/// </summary>
		private static readonly int[] KEY_SHIFT = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];

		/// <summary>
		/// Expansion permutation E (32 → 48), 0-based indices.
		/// </summary>
		internal static readonly int[] EXPAND =
		[
			31, 0, 1, 2, 3, 4, 3, 4, 5, 6, 7, 8, 7, 8, 9, 10,
			11, 12, 11, 12, 13, 14, 15, 16, 15, 16, 17, 18, 19, 20, 19, 20,
			21, 22, 23, 24, 23, 24, 25, 26, 27, 28, 27, 28, 29, 30, 31, 0
		];

		/// <summary>
		/// Permutation P (32 → 32), 0-based indices, applied after S-box substitution.
		/// </summary>
		internal static readonly int[] P_TABLE =
		[
			15, 6, 19, 20,
			28, 11, 27, 16,
			0, 14, 22, 25,
			4, 17, 30, 9,
			1, 7, 23, 13,
			31, 26, 2, 8,
			18, 12, 29, 5,
			21, 10, 3, 24
		];

		#endregion

		#region Feistel Core (f-function, S-box, Substitute)

		/// <summary>
		/// DES round function f(R, K): expands R (32→48), XORs subkey K, applies S-boxes, then permutation P (32→32).
		/// </summary>
		/// <param name="initRandoms">Right half R (32 bits).</param>
		/// <param name="subKeys">Round subkey K (48 bits).</param>
		/// <returns>32-bit output of f.</returns>
		internal static Bits TheFunction(Bits initRandoms, Bits subKeys)
		{
			Bits expandPermute = new(DesUtility.Permute(initRandoms.Data, DesUtility.EXPAND));
			if (expandPermute.Length != subKeys.Length)
				throw new Exception("Something wrong");

			Bits xor = expandPermute ^ subKeys;
			var tokens = xor.NSplit(6);

			Bits sBits = [];
			for (int i = 0; i < 8; i++)
			{
				Bits bits = tokens[i];

				int input6 = 0;
				for (int j = 0; j < 6; j++)
					input6 += ((bits[^(j + 1)] ? 0x1 : 0x0) & 0x01) << (5 - j);

				int sub = Substitute(input6, DesUtility.S_BOXES[i]);   // 0..15
				Bits subBits = new(sub, 4);                           // 4 bits
				sBits += subBits;
			}

			Bits fOut = new(DesUtility.Permute(sBits.Data, DesUtility.P_TABLE));
			return fOut;
		}

		/// <summary>
		/// Applies a single S-box to a 6-bit input encoded as an integer 0..63.
		/// </summary>
		private static int Substitute(int input6, int[][] sbox)
		{
			int row = ((input6 & 0b100000) >> 4) | (input6 & 0b1);
			int col = (input6 >> 1) & 0b1111;
			return sbox[row][col];
		}

		/// <summary>
		/// Convenience overload: forms a 6-bit integer from <paramref name="input"/> and calls <see cref="Substitute(int, int[][])"/>.
		/// </summary>
		/// <exception cref="ArgumentException">If <paramref name="input"/> length is not 6.</exception>
		private static int Substitute(Bytes input, int[][] sbox)
		{
			if (input.Length != 6)
				throw new ArgumentException("Input length mismatch");

			int input6 = 0;
			for (int i = 0; i < input.Length; i++)
				input6 += (1 << i) & (input[i] & 0b1);

			return Substitute(input6, sbox);
		}

		#endregion

		#region Padding (PKCS#7)

		/// <summary>
		/// Adds PKCS#7 padding so the length is a multiple of 8 bytes.
		/// </summary>
		internal static Bytes AddPadding(byte[] data)
		{
			int len = data.Length;
			int pad = 8 - (len % 8);

			byte[] padded = new byte[len + pad];
			data.CopyTo(padded, 0);

			for (int i = len; i < padded.Length; i++)
				padded[i] = (byte)pad;

			return padded;
		}

		/// <summary>
		/// Removes PKCS#7 padding.
		/// </summary>
		/// <param name="lazy">
		/// When true, validates only the first padding byte; when false, all padding bytes must match.
		/// </param>
		/// <returns>Unpadded data if padding is valid; otherwise returns the original data.</returns>
		internal static Bytes RemovePadding(byte[] data, bool lazy = false)
		{
			if (data == null || data.Length == 0)
				return data;

			int pad = data[^1];
			if (pad is <= 0 or > 8)
				return data;

			int start = data.Length - pad;
			if (start < 0)
				return data;

			if (!lazy)
			{
				for (int i = start; i < data.Length; i++)
					if (data[i] != pad)
						return data;
			}
			else if (data[start] != pad)
			{
				return data;
			}

			return data[..^pad];
		}

		#endregion

		/// <summary>
		/// Splits an array into equal chunks.
		/// </summary>
		/// <exception cref="ArgumentNullException"/>
		/// <exception cref="ArgumentOutOfRangeException"/>
		/// <exception cref="Exception">If length is not a multiple of split size.</exception>
		public static T[][] NSplit<T>(T[] bitArray, int splitSize = 64)
		{
			ArgumentNullException.ThrowIfNull(bitArray);
			ArgumentOutOfRangeException.ThrowIfNegativeOrZero(splitSize);

			if (bitArray.Length % splitSize != 0)
				throw new Exception("Bit array length must be a multiple of split size.");

			int chunks = bitArray.Length / splitSize;
			var split = new List<T[]>(chunks);

			for (int i = 0; i < chunks; i++)
			{
				T[] slice = bitArray[(i * splitSize)..((i + 1) * splitSize)];
				split.Add(slice);
			}

			return split.ToArray();
		}

		#region Key Schedule (PC-1/PC-2/Rotations)

		/// <summary>
		/// Interprets <paramref name="table"/> as 1-based MSB-first indices into <paramref name="src"/> and permutes accordingly.
		/// </summary>
		private static Bits PermuteMsb(Bits src, int[] table)
		{
			var msb = new bool[table.Length];

			for (int i = 0; i < table.Length; i++)
			{
				int pos1 = table[i];                 // 1..src.Length (MSB-first)
				int lsbIndex = src.Length - pos1;    // convert to public LSB-first index
				msb[i] = src[lsbIndex];
			}

			// Convert back to Bits (expects LSB-first array)
			var lsb = new bool[msb.Length];
			for (int i = 0; i < msb.Length; i++)
				lsb[i] = msb[^(i + 1)];

			return (Bits)lsb;
		}

		/// <summary>
		/// Splits 56-bit MSB-ordered <paramref name="k56"/> into C (left 28) and D (right 28).
		/// </summary>
		private static (Bits C, Bits D) Split56Msb(Bits k56)
		{
			if (k56.Length != 56)
				throw new ArgumentException("PC-1 output must be 56 bits.");

			bool[] msb = ToMsbArray(k56);

			var cMsb = new bool[28];
			var dMsb = new bool[28];

			Array.Copy(msb, 0, cMsb, 0, 28);
			Array.Copy(msb, 28, dMsb, 0, 28);

			return (FromMsbArray(cMsb), FromMsbArray(dMsb));
		}

		/// <summary>
		/// Cyclic left-rotate of a 28-bit half using MSB semantics.
		/// </summary>
		private static Bits RotateLeftMsb(Bits half28, int s)
		{
			if (half28.Length != 28)
				throw new ArgumentException("Half must be 28 bits.");

			s %= 28;
			if (s == 0)
				return half28;

			bool[] msb = ToMsbArray(half28);
			var rot = new bool[28];

			for (int i = 0; i < 28; i++)
				rot[i] = msb[(i + s) % 28];

			return FromMsbArray(rot);
		}

		/// <summary>
		/// Concatenates two MSB-ordered halves (C then D) into a 56-bit <see cref="Bits"/>.
		/// </summary>
		private static Bits ConcatMsb(Bits leftMsb, Bits rightMsb)
		{
			bool[] a = ToMsbArray(leftMsb);
			bool[] b = ToMsbArray(rightMsb);

			var msb = new bool[a.Length + b.Length];
			Array.Copy(a, 0, msb, 0, a.Length);
			Array.Copy(b, 0, msb, a.Length, b.Length);

			return FromMsbArray(msb);
		}

		/// <summary>
		/// Converts <see cref="Bits"/> to an MSB-ordered array (index 0 = MSB).
		/// </summary>
		private static bool[] ToMsbArray(Bits bits)
		{
			var msb = new bool[bits.Length];
			for (int i = 0; i < bits.Length; i++)
				msb[i] = bits[^(i + 1)];
			return msb;
		}

		/// <summary>
		/// Builds <see cref="Bits"/> from an MSB-ordered array.
		/// </summary>
		private static Bits FromMsbArray(bool[] msb)
		{
			var lsb = new bool[msb.Length];
			for (int i = 0; i < msb.Length; i++)
				lsb[i] = msb[^(i + 1)];
			return (Bits)lsb;
		}

		/// <summary>
		/// Generic permutation using 0-based indices.
		/// </summary>
		internal static T[] Permute<T>(T[] block, int[] indexes)
		{
			var result = new T[indexes.Length];
			for (int i = 0; i < indexes.Length; i++)
				result[i] = block[indexes[i]];
			return result;
		}

		#endregion

		/// <summary>
		/// Convenience console hex/ascii line for a region of bytes.
		/// </summary>
		private static void HexPrint(byte[] data, int start = 0, int length = 16)
		{
			var output = "";

			if (data == null)
			{
				output += "(null)\n";
				return;
			}

			if (start < 0) start = 0;
			if (length <= 0) return;

			if (start >= data.Length)
			{
				output += $"{start:X4}:\n";
				return;
			}

			int end = Math.Min(start + length, data.Length);

			output += $"{start:X4}: ";
			for (int i = start; i < end; i++)
				output += $"{data[i]:X2} ";

			for (int i = end; i < start + length; i++)
				output += " ";

			output += " ";

			for (int i = start; i < end; i++)
			{
				byte b = data[i];
				output += b is >= 32 and <= 126 ? (char)b : '.';
			}

			Console.WriteLine(output);
		}

		/// <summary>
		/// String overload of <see cref="HexPrint(byte[], int, int)"/>; encodes UTF-8 first.
		/// </summary>
		internal static void HexPrint(string message, int startBlock = 0, int length = 16)
		{
			byte[] data = Encoding.UTF8.GetBytes(message ?? string.Empty);
			HexPrint(data, startBlock, length);
		}

		/// <summary>
		/// Generates the 16 DES subkeys (K1..K16), each 48 bits.
		/// </summary>
		/// <param name="key64">Original 64-bit key (8 bytes; includes parity bits).</param>
		internal static List<Bits> GenerateSubKeys(Bytes key64)
		{
			// PC-1: 64 → 56 (drop parity), MSB semantics
			Bits kBits = new(key64);
			Bits k56 = PermuteMsb(kBits, KEY_PERMUTATION1);

			// Split into C and D, 28 bits each (MSB order)
			(Bits left, Bits right) = Split56Msb(k56);

			var subKeys = new List<Bits>(16);

			for (int i = 0; i < 16; i++)
			{
				int s = KEY_SHIFT[i];                // 1 or 2
				left = RotateLeftMsb(left, s);
				right = RotateLeftMsb(right, s);

				Bits CD = ConcatMsb(left, right);    // 56-bit
				Bits Ki = PermuteMsb(CD, KEY_PERMUTATION2); // 48-bit
				subKeys.Add(Ki);
			}

			return subKeys;
		}
	}
}
