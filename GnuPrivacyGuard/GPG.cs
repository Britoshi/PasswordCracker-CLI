using JetBrains.Annotations;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;

namespace GnuPrivacyGuard;

public static class GPG
{
	// ============================================================
	// LITERAL DATA HEADER
	// ============================================================
	/// <summary>
	/// Represents the parsed OpenPGP Literal Data Packet for tag 11(?). 
	/// </summary>
	public sealed class LiteralHeader
	{
		public byte Format;				// 'b', 't', or 'u'
		public int FileNameLength;
		public string FileName;
		public uint Timestamp;
		public int BodyLength;
		public int HeaderOffset;		
		public int BodyOffset;			
		public int ContentOffset;		
		public int ContentLength;
		public byte[] Plain;			

		public byte[] GetBodyRaw() => Plain[BodyOffset..(BodyOffset + BodyLength)];

		/// <summary>
		/// Returns literal content payload only (text or file bytes).
		/// </summary>
		public byte[] GetContent() => Plain[ContentOffset..(ContentOffset + ContentLength)];

		/// <summary>
		/// Pretty-print for debugging or analysis.
		/// </summary>
		public override string ToString()
		{
			StringBuilder sb = new();
			sb.AppendLine("LiteralHeader {");

			sb.AppendLine($"\tFormat        : '{(char)Format}' (0x{Format:X2})");
			sb.AppendLine($"\tFileName      : {FileName ?? "<null>"}");
			sb.AppendLine($"\tFileNameLength: {FileNameLength}");

			try
			{
				var ts = DateTimeOffset.FromUnixTimeSeconds(Timestamp);
				sb.AppendLine($"\tTimestamp     : {Timestamp} (UTC {ts:yyyy-MM-dd HH:mm:ss})");
			}
			catch
			{
				sb.AppendLine($"\tTimestamp     : {Timestamp} (invalid)");
			}

			sb.AppendLine($"\tBodyLength    : {BodyLength}");
			sb.AppendLine($"\tHeaderOffset  : {HeaderOffset}");
			sb.AppendLine($"\tBodyOffset    : {BodyOffset}");
			sb.AppendLine($"\tContentOffset : {ContentOffset}");
			sb.AppendLine($"\tContentLength : {ContentLength}");

			// content preview
			string preview;
			try
			{
				var c = GetContent();
				if (c.Length == 0)
					preview = "<empty>";
				else
				{
					var s = Encoding.UTF8.GetString(c);
					if (s.Length > 80) s = s[..80] + "...";
					preview = s.Replace("\r", "\\r").Replace("\n", "\\n");
				}
			}
			catch
			{
				preview = "<error>";
			}

			sb.AppendLine($"\tContentPreview: \"{preview}\"");
			sb.Append('}');
			return sb.ToString();
		}
	}

	// Delegate for injecting a 3DES-CFB decryption implementation
	public delegate byte[] TripleDesDecryptFunction(byte[] data, byte[] key);


	// ============================================================
	// MAIN ENTRY : READ + DECRYPT S2K → 3DES → SEIPD (tag 18)
	// ============================================================
	/// <summary>
	/// Parses a file containing:
	///    - SKESK (tag 3) using Simple-S2K MD5
	///    - SEIPD (tag 18) encrypted under derived 3DES key
	/// Returns parsed Literal Header (tag 11).
	/// </summary>
	public static LiteralHeader ParseFromFile_S2K3Des(
		byte[] passphrase,
		string path,
		TripleDesDecryptFunction decrypt3Des)
	{
		byte[] data = File.ReadAllBytes(path);
		byte[] keyBuffer = new byte[24];

		// Derive 3DES key using S2K simple-MD5
		SimpleS2K(passphrase, keyBuffer);

		// Packet 1: SKESK (we only skip it)
		ParsedPacket p1 = ProcessPacket(data);

		// Packet 2: SEIPD
		ParsedPacket p2 = ProcessPacket(data[p1.TotalLen..]);
		byte version = p2.Body[0];
		if (version != 1)
			throw new Exception($"SEIPD version must be 1, got {version}");

		// Decrypt CFB ciphertext (body[1..])
		byte[] plain = decrypt3Des(p2.Body[1..], keyBuffer);

		// Validate CFB-resync prefix
		if (!ValidPacketRng(plain))
			throw new Exception("CFB prefix check failed; incorrect passphrase or corrupted file.");

		return ParseLiteralHeader(plain);
	}


	// ============================================================
	// PARSE LITERAL DATA PACKET (Tag 11, Old-format)
	// ============================================================
	/// <summary>
	/// Parses a Literal Data Packet (tag 11) from a plaintext SEIPD buffer.
	/// Assumes OpenPGP CFB-prefix occupies the first 10 bytes.
	/// </summary>
	private static LiteralHeader ParseLiteralHeader(byte[] plain)
	{
		if (plain.Length < 14)
			throw new ArgumentException("Plain buffer too short.", nameof(plain));

		int offset = 10;				// Skip 10-byte CFB prefix

		byte hdr = plain[offset++];
		bool isNew = (hdr & 0b_0100_0000) != 0;
		if (isNew)
			throw new NotSupportedException("Literal packets must use old-format headers.");

		int tag = (hdr >> 2) & 0b_0000_1111;
		if (tag != 11)
			throw new InvalidOperationException($"Expected literal-data packet (tag 11), got {tag}");

		int lenType = hdr & 0b_0000_0011;
		if (lenType != 0)
			throw new NotSupportedException("Only one-octet old-format lengths supported.");

		byte lenByte = plain[offset++];
		int bodyLen = lenByte;

		int bodyOffset = offset;

		byte format = plain[offset++];
		int nameLen = plain[offset++];

		if (offset + nameLen + 4 > plain.Length)
			throw new ArgumentException("Filename + timestamp exceeds buffer.");

		string fileName = Encoding.ASCII.GetString(plain, offset, nameLen);
		offset += nameLen;

		uint ts =
			(uint)((plain[offset] << 24) |
			       (plain[offset + 1] << 16) |
			       (plain[offset + 2] << 8) |
			       plain[offset + 3]);
		offset += 4;

		int contentOffset = offset;

		int consumed =
			1 +        // format
			1 +        // nameLen
			nameLen +  // filename
			4;         // timestamp

		int contentLength = bodyLen - consumed;
		if (contentLength < 0 || contentOffset + contentLength > plain.Length)
			throw new ArgumentException("Literal content length invalid.");

		return new LiteralHeader
		{
			Format = format,
			FileNameLength = nameLen,
			FileName = fileName,
			Timestamp = ts,
			BodyLength = bodyLen,
			HeaderOffset = 10,
			BodyOffset = bodyOffset,
			ContentOffset = contentOffset,
			ContentLength = contentLength,
			Plain = plain
		};
	}


	// ============================================================
	// PARSED PACKET STRUCT
	// ============================================================
	private readonly struct ParsedPacket
	{
		public readonly int Tag; //like we dont use this???
		public readonly bool NewFormat;
		public readonly int HeaderLen;
		public readonly int BodyLen;
		public readonly byte[] Body;
		public int TotalLen => HeaderLen + BodyLen;

		public ParsedPacket(int tag, bool newFormat, int headerLen, int bodyLen, byte[] body)
		{
			Tag = tag;
			NewFormat = newFormat;
			HeaderLen = headerLen;
			BodyLen = bodyLen;
			Body = body;
		}
	}


	// ============================================================
	// PASS-PHRASE → 3DES KEY (Simple S2K MD5)
	// ============================================================
	private delegate byte[] HashFunction(byte[] data);

	/// <summary>
	/// Simple-S2K  
	/// </summary>
	private static void SimpleS2K(
		byte[] passPhrase,
		Span<byte> keyBuffer,
		//I did delegates just in case i wanted that extra credit. :)
		HashFunction? hashFunction = null)
	{
		hashFunction ??= MD5.HashData;
		if (keyBuffer.Length < 24)
			throw new ArgumentException("Key buffer must be 24 bytes.");

		byte[] h1 = hashFunction(passPhrase);

		byte[] h2Input = new byte[1 + passPhrase.Length];
		Buffer.BlockCopy(passPhrase, 0, h2Input, 1, passPhrase.Length);

		byte[] h2 = hashFunction(h2Input);

		h1.CopyTo(keyBuffer);
		h2.AsSpan(0, 8).CopyTo(keyBuffer[16..24]);
	}


	// ============================================================
	// CFB PREFIX VALIDATION (OpenPGP requirement)
	// ============================================================
	private static bool ValidPacketRng(byte[] p)
	{ 
		return p.Length >= 10 &&
		       p[6] == p[8] &&
		       p[7] == p[9];
	}


	// ============================================================
	// PACKET PARSER (new & old format)
	// ============================================================
	/// <summary>
	/// Parses a single OpenPGP packet from the start of <paramref name="data"/>. 
	/// </summary>
	private static ParsedPacket ProcessPacket(byte[] data)
	{
		const byte VALID_MASK = 0b_1000_0000;
		const byte NEW_MASK = 0b_0100_0000;
		const byte TAG_NEW = 0b_0011_1111;
		const byte TAG_OLD = 0b_0000_1111;

		if (data.Length < 2)
			throw new ArgumentException("Packet buffer too short.", nameof(data));

		byte hdr = data[0];
		if ((hdr & VALID_MASK) == 0)
			throw new Exception("Invalid packet: MSB not set.");

		bool isNew = (hdr & NEW_MASK) != 0;
		int tag = isNew ? (hdr & TAG_NEW) : (hdr & TAG_OLD);

		int headerLen, bodyLen;

		if (isNew)
		{
			byte L = data[1];

			if (L < 192)
			{
				headerLen = 2;
				bodyLen = L;
			}
			else if (L <= 223)
			{
				if (data.Length < 3)
					throw new ArgumentException("Packet too short for 2-octet length.");
				headerLen = 3;
				bodyLen = ((L - 192) << 8) + data[2] + 192;
			}
			else if (L == 255)
			{
				if (data.Length < 6)
					throw new ArgumentException("Packet too short for 5-octet length.");
				headerLen = 6;
				bodyLen =
					(data[2] << 24) |
					(data[3] << 16) |
					(data[4] << 8) |
					data[5];
			}
			else
			{
				throw new NotSupportedException("Partial-length packets not supported.");
			}
		}
		else
		{
			int lenType = hdr & 0x03;

			switch (lenType)
			{
				case 0:
					headerLen = 2;
					bodyLen = data[1];
					break;

				case 1:
					if (data.Length < 3)
						throw new ArgumentException("Old-format 2-octet too short.");
					headerLen = 3;
					bodyLen = (data[1] << 8) | data[2];
					break;

				case 2:
					if (data.Length < 5)
						throw new ArgumentException("Old-format 4-octet too short.");
					headerLen = 5;
					bodyLen =
						(data[1] << 24) |
						(data[2] << 16) |
						(data[3] << 8) |
						data[4];
					break;

				default:
					throw new NotSupportedException("Indeterminate old-format length unsupported.");
			}
		}

		if (headerLen + bodyLen > data.Length)
			throw new ArgumentException("Declared packet length exceeds buffer.");

		byte[] body = new byte[bodyLen];
		Array.Copy(data, headerLen, body, 0, bodyLen);

		return new ParsedPacket(tag, isNew, headerLen, bodyLen, body);
	}


	//POOPPY PRINT
	[UsedImplicitly]
	public static void print(params object[] args)
	{
		StringBuilder sb = new();
		foreach (var a in args) sb.Append(a);
		Console.WriteLine(sb.ToString());
	}
}
