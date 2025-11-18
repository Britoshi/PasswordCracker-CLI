namespace DES_Section;

/// <summary>
/// Classic DES (Data Encryption Standard) implementation supporting ECB, CBC, and OFB modes,
/// with PKCS#7 padding where appropriate. This class exposes high-level encrypt/decrypt entry
/// points that delegate to mode-specific helpers and low-level single-block primitives.
/// <para>
/// Inputs and outputs are represented by <c>Bytes</c>. Single-block operations use 8-byte
/// blocks, and keys are 8 bytes (including parity bits).
/// </para>
/// </summary>
public static class Des
{
	public abstract class EncryptionClass;
	public abstract class InitializerClass(Bytes iv) : EncryptionClass
	{
		internal Bytes Iv = iv;
	}
	public sealed class Ecb : EncryptionClass;
	public sealed class Cbc(Bytes iv) : InitializerClass(iv);
	public sealed class Ofb(Bytes iv) : InitializerClass(iv);
	public sealed class Gpg : EncryptionClass;

	#region Public API (Encrypt/Decrypt + Utilities)

	/// <summary>
	/// Encrypts <paramref name="data"/> with DES using the specified <paramref name="encryptionClass"/>.
	/// Defaults to ECB when <paramref name="encryptionClass"/> is <see langword="null"/>.
	/// </summary>
	/// <param name="data">Plaintext as arbitrary-length bytes.</param>
	/// <param name="key">DES key (exactly 8 bytes including parity).</param>
	/// <param name="encryptionClass">
	/// Mode descriptor:
	/// <list type="bullet">
	/// <item><description><see cref="Ecb"/> → DES-ECB with PKCS#7 padding.</description></item>
	/// <item><description><see cref="Cbc"/> → DES-CBC with PKCS#7 padding (requires 8-byte IV).</description></item>
	/// <item><description><see cref="Ofb"/> → DES-OFB (stream mode; no padding).</description></item>
	/// </list>
	/// </param>
	/// <returns>
	/// Ciphertext. For ECB/CBC, length is a multiple of 8. For OFB, length equals plaintext length.
	/// </returns>
	/// <exception cref="ArgumentException">Thrown if key or IV sizes are invalid for the selected mode.</exception>
	public static Bytes Encrypt(Bytes data, Bytes key, EncryptionClass? encryptionClass = null, bool padding = true)
	{
		encryptionClass ??= new Ecb();
		return encryptionClass switch
		{
			Cbc cbc => EncryptCbc(data, key, cbc.Iv),
			Ofb ofb => EncryptOfb(data, key, ofb.Iv),
			_ => EncryptEcb(data, key, padding)
		};
	}

	/// <summary>
	/// Decrypts <paramref name="data"/> with DES using the specified <paramref name="encryptionClass"/>.
	/// Defaults to ECB when <paramref name="encryptionClass"/> is <see langword="null"/>.
	/// </summary>
	/// <param name="data">Ciphertext.</param>
	/// <param name="key">DES key (exactly 8 bytes including parity).</param>
	/// <param name="encryptionClass">
	/// Mode descriptor matching that used during encryption:
	/// <list type="bullet">
	/// <item><description><see cref="Ecb"/> → DES-ECB with strict PKCS#7 unpadding.</description></item>
	/// <item><description><see cref="Cbc"/> → DES-CBC with strict PKCS#7 unpadding (requires 8-byte IV).</description></item>
	/// <item><description><see cref="Ofb"/> → DES-OFB (stream mode; no padding to remove).</description></item>
	/// </list>
	/// </param>
	/// <returns>
	/// Recovered plaintext. For OFB, length equals ciphertext length; for ECB/CBC, padding is removed.
	/// </returns>
	/// <exception cref="ArgumentException">Thrown if key or IV sizes are invalid for the selected mode, or ciphertext size is invalid for block modes.</exception>
	public static Bytes Decrypt(Bytes data, Bytes key, EncryptionClass? encryptionClass = null)
	{
		encryptionClass ??= new Ecb();
		return encryptionClass switch
		{
			Cbc cbc => DecryptCbc(data, key, cbc.Iv),
			Ofb ofb => DecryptOfb(data, key, ofb.Iv),
			_ => DecryptEcb(data, key)
		};
	}

	/// <summary>
	/// DES-ECB encryption with PKCS#7 padding.
	/// </summary>
	private static Bytes EncryptEcb(Bytes data, Bytes key, bool padding)
	{
		if (key.Length != 8) throw new ArgumentException("DES key must be exactly 8 bytes.", nameof(key));

		// Pad to 8-byte blocks (PKCS#7)
		
		Bytes padded = padding ? DesUtility.AddPadding((byte[])data) : data;
		var src = (byte[])padded;
		var outBuf = new byte[src.Length];

		for (int i = 0; i < src.Length; i += 8)
		{
			var block = new byte[8];
			Array.Copy(src, i, block, 0, 8);

			Bytes enc = EncryptBlock(block, key);
			Array.Copy((byte[])enc, 0, outBuf, i, 8);
		}
		return outBuf;
	}

	/// <summary>
	/// DES-CBC encryption with PKCS#7 padding.
	/// </summary>
	private static Bytes EncryptCbc(Bytes data, Bytes key, Bytes iv)
	{
		if (key.Length != 8) throw new ArgumentException("DES key must be exactly 8 bytes.", nameof(key));
		if (iv.Length != 8) throw new ArgumentException("DES IV must be exactly 8 bytes.", nameof(iv));

		// Pad to 8-byte blocks (PKCS#7)
		var padded = DesUtility.AddPadding((byte[])data);
		var src = (byte[])padded;
		var outBuf = new byte[src.Length];

		for (int i = 0; i < src.Length; i += 8)
		{
			var plainBlock = new byte[8];
			Array.Copy(src, i, plainBlock, 0, 8);

			// XOR with previous ciphertext (or IV for the first block)
			Bytes prev = i == 0 ? iv : new Bytes(outBuf[(i - 8)..i]);
			Bytes xored = new Bytes(plainBlock) ^ prev;

			Bytes enc = EncryptBlock(xored, key);
			Array.Copy((byte[])enc, 0, outBuf, i, 8);
		}
		return outBuf;
	}

	/// <summary>
	/// DES-OFB encryption (stream mode). No padding is added; the output length equals the input length.
	/// </summary>
	private static Bytes EncryptOfb(Bytes data, Bytes key, Bytes iv)
	{
		if (key.Length != 8) throw new ArgumentException("DES key must be exactly 8 bytes.", nameof(key));

		// Stream mode: process full blocks, tail handled without padding.
		int offset = data.Length % 8;
		var src = (byte[])data;
		var outBuf = new byte[src.Length];

		for (int i = 0; i < src.Length; i += 8)
		{
			Bytes keystream = EncryptBlock(iv, key);
			iv = keystream;

			if (i + 8 > src.Length && offset != 0)
			{
				var blockTail = new byte[offset];
				Array.Copy(src, i, blockTail, 0, offset);

				var encBytes = (byte[])(((byte[])keystream)[..offset] ^ new Bytes(blockTail));
				Array.Copy(encBytes, 0, outBuf, i, offset);
			}
			else
			{
				var block = new byte[8];
				Array.Copy(src, i, block, 0, 8);

				var encBytes = (byte[])(keystream ^ block);
				Array.Copy(encBytes, 0, outBuf, i, 8);
			}
		}
		return outBuf;
	}

	/// <summary>
	/// DES-ECB decryption with strict PKCS#7 unpadding.
	/// </summary>
	private static Bytes DecryptEcb(Bytes ciphertext, Bytes key)
	{
		if (key.Length != 8) throw new ArgumentException("DES key must be exactly 8 bytes.", nameof(key));
		if (ciphertext.Length == 0 || (ciphertext.Length % 8) != 0)
			throw new ArgumentException("Ciphertext length must be a non-zero multiple of 8 bytes.", nameof(ciphertext));

		var src = (byte[])ciphertext;
		var outBuf = new byte[src.Length];

		for (int i = 0; i < src.Length; i += 8)
		{
			var block = new byte[8];
			Array.Copy(src, i, block, 0, 8);

			var dec = DecryptBlock(block, key);
			Array.Copy((byte[])dec, 0, outBuf, i, 8);
		}

		// Strict PKCS#7 removal
		return DesUtility.RemovePadding(outBuf, lazy: false);
	}

	/// <summary>
	/// DES-CBC decryption with strict PKCS#7 unpadding.
	/// </summary>
	private static Bytes DecryptCbc(Bytes ciphertext, Bytes key, Bytes iv)
	{
		if (key.Length != 8) throw new ArgumentException("DES key must be exactly 8 bytes.", nameof(key));
		if (ciphertext.Length == 0 || (ciphertext.Length % 8) != 0)
			throw new ArgumentException("Ciphertext length must be a non-zero multiple of 8 bytes.", nameof(ciphertext));

		var src = (byte[])ciphertext;
		var outBuf = new byte[src.Length];

		for (int i = 0; i < src.Length; i += 8)
		{
			var block = new byte[8];
			Array.Copy(src, i, block, 0, 8);

			var dec = DecryptBlock(block, key);
			dec ^= iv;           // XOR with previous ciphertext (or IV)
			iv = block;          // next IV is current ciphertext block

			Array.Copy((byte[])dec, 0, outBuf, i, 8);
		}

		// Strict PKCS#7 removal
		return DesUtility.RemovePadding(outBuf, lazy: false);
	}

	/// <summary>
	/// DES-OFB decryption. Identical to encryption (stream XOR).
	/// </summary>
	private static Bytes DecryptOfb(Bytes ciphertext, Bytes key, Bytes iv) =>
		EncryptOfb(ciphertext, key, iv);

	#endregion

	#region Block Encrypt/Decrypt (Single 8-byte Block)

	/// <summary>
	/// Encrypts a single 8-byte block with DES (16-round Feistel) using IP and IP⁻¹.
	/// </summary>
	private static Bytes EncryptBlock(Bytes block8, Bytes key8)
	{
		if (block8.Length != 8) throw new ArgumentException("Plaintext block must be 8 bytes.");
		if (key8.Length != 8) throw new ArgumentException("Key must be 8 bytes.");

		// 1) Initial Permutation (IP) — tables are 0-based
		Bits bits = new(DesUtility.Permute(new Bits(block8).Data, DesUtility.IP0));

		// 2) Split L0 || R0
		Bits l = new(bits.Data[..32]);
		Bits r = new(bits.Data[32..]);

		// 3) Key schedule (16 subkeys)
		var subKeys = DesUtility.GenerateSubKeys(key8);

		// 4) 16 Feistel rounds
		for (int i = 0; i < 16; i++)
		{
			Bits f = DesUtility.TheFunction(r, subKeys[i]);
			Bits newL = r;
			Bits newR = l ^ f;
			l = newL;
			r = newR;
		}

		// 5) Swap then apply IP⁻¹
		Bits pre = new Bits(r.Data) + new Bits(l.Data);
		Bits c = new(DesUtility.Permute(pre.Data, DesUtility.IP_INV0));
		return c.ToBytes();
	}

	/// <summary>
	/// Decrypts a single 8-byte block with DES by applying the subkeys in reverse order.
	/// </summary>
	private static Bytes DecryptBlock(Bytes block8, Bytes key8)
	{
		if (block8.Length != 8) throw new ArgumentException("Ciphertext block must be 8 bytes.");
		if (key8.Length != 8) throw new ArgumentException("Key must be 8 bytes.");

		Bits bits = new(DesUtility.Permute(new Bits(block8).Data, DesUtility.IP0));
		Bits l = new(bits.Data[..32]);
		Bits r = new(bits.Data[32..]);

		var subKeys = DesUtility.GenerateSubKeys(key8);

		for (int i = 15; i >= 0; i--)
		{
			Bits f = DesUtility.TheFunction(r, subKeys[i]);
			Bits newL = r;
			Bits newR = l ^ f;
			l = newL;
			r = newR;
		}

		Bits pre = new Bits(r.Data) + new Bits(l.Data);
		Bits p = new(DesUtility.Permute(pre.Data, DesUtility.IP_INV0));
		return p.ToBytes();
	}

	#endregion
}
