using DES_Section;
using System.Buffers;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text; 

namespace WinPassProject;

public static unsafe partial class LanManager
{
    public static bool UseBuiltIn = false;
    private static readonly byte[] CONST_STRING_BYTES = Encoding.ASCII.GetBytes("KGS!@#$%");

    [LibraryImport("kernel32.dll")]
    private static partial uint GetOEMCP();

    private static volatile uint _sCachedOem;
    private static volatile Encoding? _sCachedEnc;

    /// <summary>
    /// Returns the Encoding for the current OEM code page.
    /// Cache the result for performance.
    /// </summary>
    /// <returns>Either a new or cached Encoder</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Encoding GetOemEncoding()
    {
        uint oem = GetOEMCP();
        Encoding? enc = _sCachedEnc;
        if (enc != null && _sCachedOem == oem) return enc;

        Encoding newEnc = Encoding.GetEncoding((int)oem, EncoderFallback.ReplacementFallback,
            DecoderFallback.ReplacementFallback);
        _sCachedEnc = newEnc;
        Volatile.Write(ref _sCachedOem, oem);
        return newEnc;
    }

    /// <summary>
    /// Hash a password to a 16-byte LM hash and store it in dest16.
    /// </summary>
    /// <param name="password"></param>
    /// <param name="dest16"></param>
    /// <exception cref="ArgumentException"></exception>
    [MethodImpl(MethodImplOptions.AggressiveOptimization | MethodImplOptions.AggressiveInlining)]
    private static void HashPrecheckedTo(string password, Span<byte> dest16)
    {
        if (dest16.Length < 16) throw new ArgumentException("dest16 must be at least 16 bytes.");

        ReadOnlySpan<char> src = password.AsSpan();
        int len = src.Length;
        Span<char> upper14 = stackalloc char[14];
        for (var i = 0; i < len; i++)
            //Not really necessary, but i don't think it costs that much performance.
            upper14[i] = char.ToUpperInvariant(src[i]);
        Span<byte> bytes14 = stackalloc byte[14];
        bytes14.Clear();
        GetOemEncoding().GetBytes(upper14[..len], bytes14);
        GetKeyHalfTo(bytes14[..7], dest16[..8]);

        //We don't even have to hash the rest if the pw is less than 7
        //So we just kinda shove those 0xAA...(default empty hash) into the result
        if (password.Length <= 7)
        {
            //Pretty self-explanatory.
            var lmSecondHalfConst = 0xAAD3B435B51404EEUL;
            Span<byte> d2 = dest16.Slice(8, 8);
            d2[0] = (byte)(lmSecondHalfConst >> 56);
            d2[1] = (byte)(lmSecondHalfConst >> 48);
            d2[2] = (byte)(lmSecondHalfConst >> 40);
            d2[3] = (byte)(lmSecondHalfConst >> 32);
            d2[4] = (byte)(lmSecondHalfConst >> 24);
            d2[5] = (byte)(lmSecondHalfConst >> 16);
            d2[6] = (byte)(lmSecondHalfConst >> 8);
            d2[7] = (byte)(lmSecondHalfConst);
        }
        else
        {
            GetKeyHalfTo(bytes14[7..], dest16.Slice(8, 8));
        }
    }

    /// <summary>
    /// My beautiful, fast and not horrible LM Hasher. It is only fast if it uses the built-in DES.
    /// </summary>
    /// <param name="password">password: must be less than 15 characters.</param>
    /// <param name="firstHalf">take the first 7 or last 7 to hash.</param>
    /// <returns>The LM hash.</returns> 
    public static byte[] Hash(string password, bool firstHalf)
    {
        ArgumentNullException.ThrowIfNull(password);

        // Manual trim (avoid new string from Trim())
        ReadOnlySpan<char> s = password.AsSpan();
        if (s.Length > 14)
            throw new ArgumentException("Password must be less than 15 characters.");

        // Get full 16-byte hash
        Span<byte> full16 = stackalloc byte[16];
        HashPrecheckedTo(new string(s), full16);

        // Return only the requested half
        var result = new byte[8];
        if (firstHalf)
            full16[..8].CopyTo(result);
        else
            full16.Slice(8, 8).CopyTo(result);

        return result;
    }


    /// <summary>
    /// This generates the 8 byte DES key from the 7 byte half by adding the parity bit to the end.
    /// Then it returns the encrypted 8 byte key to dest8.
    /// </summary>
    /// <param name="half7">Half of the password data</param>
    /// <param name="dest8">Return destination of encrypted data</param>
    [MethodImpl(MethodImplOptions.AggressiveOptimization | MethodImplOptions.AggressiveInlining)]
    private static void GetKeyHalfTo(ReadOnlySpan<byte> half7, Span<byte> dest8)
    {
        Span<byte> key8 = stackalloc byte[8];
        CreateDesKey(half7, key8);

        if (UseBuiltIn)
            //Man. I tried my Des module and it sucks. So for testing if the cracking 
            // so just to test if the algoritm itself works, I have a built-in one.
            // I much prefer fast over not fast :D
            BuiltInDesEncryptBlock(CONST_STRING_BYTES, key8, dest8);
        else
        {
            //POOPOO slow code, I'm going to rewrite this eventually so it is GC friendly and super duper fast.
            //Eventually not even needing built-in.
            byte[] block = Des.Encrypt(CONST_STRING_BYTES, key8.ToArray(), padding: false);
            block.AsSpan(0, 8).CopyTo(dest8);
        }
    }

    /// <summary>
    /// Microsoft's built-in DES encryption. It'll return the 8 byte result without the default des padding.
    /// Thank you microsoft.
    /// </summary>
    /// <param name="block8">input data</param>
    /// <param name="key8">key data</param>
    /// <param name="dest8">return destination of the data</param>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void BuiltInDesEncryptBlock(ReadOnlySpan<byte> block8, ReadOnlySpan<byte> key8, Span<byte> dest8)
    {
        using var des = DES.Create();
        des.Mode = CipherMode.ECB;
        des.Padding = PaddingMode.None;
        des.Key = key8.ToArray();

        using ICryptoTransform enc = des.CreateEncryptor();
        //I learned there is a thing called ArrayPool.
        //I can use it like a shareable house and rent space out.
        byte[] rentedIn = ArrayPool<byte>.Shared.Rent(8);
        byte[] rentedOut = ArrayPool<byte>.Shared.Rent(8);

        try
        {
            block8.CopyTo(rentedIn);
            int n = enc.TransformBlock(rentedIn, 0, 8, rentedOut, 0);
            Debug.Assert(n == 8);
            new ReadOnlySpan<byte>(rentedOut, 0, 8).CopyTo(dest8);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rentedIn, clearArray: true);
            ArrayPool<byte>.Shared.Return(rentedOut, clearArray: true);
        }
    }

    /// <summary>
    /// This generates the 8 byte DES key from the 7 byte half by adding the parity bit to the end.
    /// </summary>
    /// <param name="sevenBytes">password data</param>
    /// <param name="dest8">return destination of the padded data</param>
    [MethodImpl(MethodImplOptions.AggressiveOptimization | MethodImplOptions.AggressiveInlining)]
    private static void CreateDesKey(ReadOnlySpan<byte> sevenBytes, Span<byte> dest8)
    {
        //Initially did with 0xFE 0b11111110.
        // The initial idea was get the 7 * i bit and shove it down 8 * i, where it'll default to padding naturally. 
        // but i somehow did it backwords and man i ran into problemssssss
        // welp. This honestly shouldn't have taken this long, but here we are.

        Debug.Assert(sevenBytes.Length >= 7);
        Debug.Assert(dest8.Length >= 8);

        ulong bits =
            ((ulong)sevenBytes[0] << 48) |
            ((ulong)sevenBytes[1] << 40) |
            ((ulong)sevenBytes[2] << 32) |
            ((ulong)sevenBytes[3] << 24) |
            ((ulong)sevenBytes[4] << 16) |
            ((ulong)sevenBytes[5] << 8) |
            ((ulong)sevenBytes[6] << 0);

        dest8[0] = (byte)(((bits >> 49) & 0x7FUL) << 1);
        dest8[1] = (byte)(((bits >> 42) & 0x7FUL) << 1);
        dest8[2] = (byte)(((bits >> 35) & 0x7FUL) << 1);
        dest8[3] = (byte)(((bits >> 28) & 0x7FUL) << 1);
        dest8[4] = (byte)(((bits >> 21) & 0x7FUL) << 1);
        dest8[5] = (byte)(((bits >> 14) & 0x7FUL) << 1);
        dest8[6] = (byte)(((bits >> 7) & 0x7FUL) << 1);
        dest8[7] = (byte)(((bits >> 0) & 0x7FUL) << 1);
    }
}