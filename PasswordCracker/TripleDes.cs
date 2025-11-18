namespace DES_Section;

/// <summary>
/// Triple DES (3DES) implementation built on DES single-block primitives.
/// Implements the EDE (Encrypt-Decrypt-Encrypt) construction with three
/// independent 8-byte keys (24-byte concatenated key), and supports ECB,
/// CBC, and OFB modes. ECB/CBC use PKCS#7 padding; OFB is a stream mode
/// and therefore does not use padding.
/// <para>
/// The 24-byte key is interpreted as K1 || K2 || K3. For EDE:
/// <list type="bullet">
/// <item><description>Encryption: E<sub>K3</sub>( D<sub>K2</sub>( E<sub>K1</sub>(·) ) )</description></item>
/// <item><description>Decryption: D<sub>K1</sub>( E<sub>K2</sub>( D<sub>K3</sub>(·) ) )</description></item>
/// </list>
/// </para>
/// </summary>
public static class TripleDes
{
    /// <summary>
    /// Encrypts <paramref name="data"/> using 3DES in the specified mode.
    /// Defaults to ECB when <paramref name="encryptionClass"/> is <see langword="null"/>.
    /// </summary>
    /// <param name="data">Plaintext as arbitrary-length bytes.</param>
    /// <param name="key">Concatenated 3DES key K1||K2||K3 (exactly 24 bytes, each 8 bytes including parity).</param>
    /// <param name="encryptionClass">
    /// Mode descriptor:
    /// <list type="bullet">
    /// <item><description><see cref="Des.Ecb"/> → 3DES-ECB with PKCS#7 padding.</description></item>
    /// <item><description><see cref="Des.Cbc"/> → 3DES-CBC with PKCS#7 padding (requires 8-byte IV).</description></item>
    /// <item><description><see cref="Des.Ofb"/> → 3DES-OFB (stream mode; no padding).</description></item>
    /// </list>
    /// </param>
    /// <returns>Ciphertext. For ECB/CBC, length is a multiple of 8. For OFB, length equals plaintext length.</returns>
    /// <exception cref="ArgumentException">Thrown if key or IV sizes are invalid for the selected mode.</exception>
    public static Bytes Encrypt(Bytes data, Bytes key, Des.EncryptionClass? encryptionClass = null)
    {
        encryptionClass ??= new Des.Ecb();
        return encryptionClass switch
        {
            Des.Cbc cbc => EncryptCbc(data, key, cbc.Iv),
            Des.Ofb ofb => EncryptOfb(data, key, ofb.Iv),
            _ => EncryptEcb(data, key)
        };
    }

    /// <summary>
    /// Decrypts <paramref name="data"/> using 3DES in the specified mode.
    /// Defaults to ECB when <paramref name="encryptionClass"/> is <see langword="null"/>.
    /// </summary>
    /// <param name="data">Ciphertext.</param>
    /// <param name="key">Concatenated 3DES key K1||K2||K3 (exactly 24 bytes, each 8 bytes including parity).</param>
    /// <param name="encryptionClass">
    /// Mode descriptor matching that used during encryption:
    /// <list type="bullet">
    /// <item><description><see cref="Des.Ecb"/> → 3DES-ECB with strict PKCS#7 unpadding.</description></item>
    /// <item><description><see cref="Des.Cbc"/> → 3DES-CBC with strict PKCS#7 unpadding (requires 8-byte IV).</description></item>
    /// <item><description><see cref="Des.Ofb"/> → 3DES-OFB (stream mode; no padding to remove).</description></item>
    /// </list>
    /// </param>
    /// <returns>Recovered plaintext. For OFB, length equals ciphertext length; for ECB/CBC, padding is removed.</returns>
    /// <exception cref="ArgumentException">Thrown if key or IV sizes are invalid for the selected mode, or ciphertext size is invalid for block modes.</exception>
    public static Bytes Decrypt(Bytes data, Bytes key, Des.EncryptionClass? encryptionClass = null)
    {
        encryptionClass ??= new Des.Ecb();
        return encryptionClass switch
        {
            Des.Cbc cbc => DecryptCbc(data, key, cbc.Iv),
            Des.Ofb ofb => DecryptOfb(data, key, ofb.Iv),
            _ => DecryptEcb(data, key)
        };
    }

    // private static Bytes EncryptGpg(Bytes data, Bytes key24)
    // {
    //     
    // }

    public static Bytes DecryptGpg2(Bytes data, Bytes key24)
    {
        if (key24.Length != 24)
            throw new ArgumentException("3DES key must be exactly 24 bytes. It is: " + key24.Length, nameof(key24));

        var src = (byte[])data;
        if (src.Length < 10)
            throw new ArgumentException("OpenPGP 3DES CFB ciphertext must be at least 10 bytes.", nameof(data));

        Console.WriteLine("Cipher[0..15]: " + BitConverter.ToString(src, 0, Math.Min(16, src.Length)));
        Console.WriteLine("Key24        : " + BitConverter.ToString((byte[])key24));

        var splitKey = key24.NSplit(8);
        var subKeys1 = DesUtility.GenerateSubKeys(splitKey[0]);
        // subKeys1.Reverse();
        var subKeys2 = DesUtility.GenerateSubKeys(splitKey[1]);
        // subKeys2.Reverse();
        var subKeys3 = DesUtility.GenerateSubKeys(splitKey[2]);
        // subKeys3.Reverse();

        byte[] outBuf = new byte[src.Length];
        byte[] fr = new byte[8]; // all zeros

        Bytes TripleEde(Bytes block)
        {
            var x = EncryptBlock(block, subKeys1);
            x = DecryptBlock(x, subKeys2);
            x = EncryptBlock(x, subKeys3);
            return x;
        }

        // First keystream block B(FR) with FR = 0
        var ks0 = (byte[])TripleEde(new Bytes(fr));
        Console.WriteLine("KS0 (FR=0)  : " + BitConverter.ToString(ks0));

        // --- First 8 bytes ---
        for (int i = 0; i < 8; i++)
            outBuf[i] = (byte)(src[i] ^ ks0[i]);

        Console.WriteLine("P[0..7]     : " + BitConverter.ToString(outBuf, 0, 8));

        // FR = C[0..7]
        Buffer.BlockCopy(src, 0, fr, 0, 8);

        // --- Next 2 bytes (check bytes) ---
        var ks1 = (byte[])TripleEde(new Bytes(fr));
        outBuf[8] = (byte)(src[8] ^ ks1[0]);
        outBuf[9] = (byte)(src[9] ^ ks1[1]);
        Console.WriteLine("P[8..9]     : " + BitConverter.ToString(outBuf, 8, 2));

        // Resync: FR = C[2..9]
        for (int i = 0; i < 6; i++)
            fr[i] = src[i + 2];
        fr[6] = src[8];
        fr[7] = src[9];

        // --- Remaining bytes ---
        for (int j = 10; j < src.Length; j++)
        {
            var ks = (byte[])TripleEde(new Bytes(fr));
            outBuf[j] = (byte)(src[j] ^ ks[0]);

            for (int k = 0; k < 7; k++)
                fr[k] = fr[k + 1];
            fr[7] = src[j];
        }

        return new Bytes(outBuf);
    }

    public static Bytes DecryptPgp(Bytes data, Bytes key24)
    {
        if (key24.Length != 24)
            throw new ArgumentException("3DES key must be exactly 24 bytes. It is: " + key24.Length, nameof(key24));

        var splitKey = key24.NSplit(8);
        var subKeys1 = DesUtility.GenerateSubKeys(splitKey[0]);
        var subKeys2 = DesUtility.GenerateSubKeys(splitKey[1]);
        var subKeys3 = DesUtility.GenerateSubKeys(splitKey[2]);

        // Stream mode: process full blocks, tail handled without padding.
        int offset = data.Length % 8;
        var src = (byte[])data;
        var outBuf = new byte[src.Length];

        Bytes iv = new byte[8];

        iv = EncryptBlock(iv, subKeys1);
        iv = DecryptBlock(iv, subKeys2);
        iv = EncryptBlock(iv, subKeys3);
        Array.Copy((iv ^ data.ToArray()[..8]).ToArray(), 0,
            outBuf, 0, 8);

        iv = data.ToArray()[..8];
        iv = EncryptBlock(iv, subKeys1);
        iv = DecryptBlock(iv, subKeys2);
        iv = EncryptBlock(iv, subKeys3);
        Array.Copy((iv ^ data.ToArray()[8..16]).ToArray(), 0,
            outBuf, 8, 8);

        for (int i = 2 * 8; i < src.Length; i += 8)
        {
            iv = data.ToArray()[i..(i + 8)];
            iv = EncryptBlock(iv, subKeys1);
            iv = DecryptBlock(iv, subKeys2);
            iv = EncryptBlock(iv, subKeys3);

            if (i + 8 > src.Length && offset != 0)
            {
                var block = new byte[offset];
                Array.Copy(src, i, block, 0, offset);

                var encBytes = (byte[])(((byte[])iv)[..offset] ^ new Bytes(block));
                Array.Copy(encBytes, 0, outBuf, i, offset);
            }
            else
            {
                var block = new byte[8];
                Array.Copy(src, i, block, 0, 8);

                var encBytes = (byte[])(iv ^ block);
                Array.Copy(encBytes, 0, outBuf, i, 8);
            }
        }

        return outBuf;
    }

    /// <summary>
    /// The regular old 3DES, but it's CFB fitted specifically for OpenPGP. 
    /// </summary>
    /// <param name="data">Ciphertext to decrypt. May contain a final partial block.</param>
    /// <param name="key24">24-byte 3DES key.</param>
    /// <returns>Plaintext of the same length as <paramref name="data"/>.</returns>
    /// <exception cref="ArgumentException">AnGRY if the key is not exactly 24 bytes.</exception>
    public static byte[] DecryptGpg(byte[] data, byte[] key24) => 
        DecryptGpg(new Bytes(data), new Bytes(key24));

    private static Bytes DecryptGpg(Bytes data, Bytes key24)
    {
        if (key24.Length != 24)
            throw new ArgumentException("3DES key must be exactly 24 bytes. It is: " + key24.Length, nameof(key24));

        Bytes[] splitKey = key24.NSplit(8);
        List<Bits> subKeys1 = DesUtility.GenerateSubKeys(splitKey[0]);
        List<Bits> subKeys2 = DesUtility.GenerateSubKeys(splitKey[1]);
        List<Bits> subKeys3 = DesUtility.GenerateSubKeys(splitKey[2]);

        var src = (byte[])data;
        var outBuf = new byte[src.Length];
 
        if (src.Length == 0)
            return outBuf;

        Bytes iv = new byte[8]; 
        iv = EncryptBlock(iv, subKeys1);
        iv = DecryptBlock(iv, subKeys2);
        iv = EncryptBlock(iv, subKeys3);

        int remaining = src.Length;
        int blockLen = Math.Min(8, remaining);

        var block0 = new byte[blockLen];
        Array.Copy(src, 0, block0, 0, blockLen);
        
        //I don't think this is necessary, but good to be safe.
        if (blockLen == 8)
        {
            var encBytes0 = (byte[])(iv ^ block0);
            Array.Copy(encBytes0, 0, outBuf, 0, blockLen);
        }
        else
        { 
            var keystream0 = ((byte[])iv)[..blockLen];
            var encBytes0 = (byte[])(keystream0 ^ new Bytes(block0));
            Array.Copy(encBytes0, 0, outBuf, 0, blockLen);
            return outBuf;
        }

        remaining -= blockLen;
        if (remaining <= 0)
            return outBuf;
 
        // THE 8-16 BLOCKS
        if (src.Length > 8)
        {
            // Feedback is previous ciphertext block C0
            var prev = new byte[8];
            Array.Copy(src, 0, prev, 0, 8);

            iv = prev;
            iv = EncryptBlock(iv, subKeys1);
            iv = DecryptBlock(iv, subKeys2);
            iv = EncryptBlock(iv, subKeys3);

            blockLen = Math.Min(8, src.Length - 8);
            var block1 = new byte[blockLen];
            Array.Copy(src, 8, block1, 0, blockLen);

            if (blockLen == 8)
            {
                var encBytes1 = (byte[])(iv ^ block1);
                Array.Copy(encBytes1, 0, outBuf, 8, blockLen);
            }
            else
            {
                // Short second block, safe handling and return
                var keystream1 = ((byte[])iv)[..blockLen];
                var encBytes1 = (byte[])(keystream1 ^ new Bytes(block1));
                Array.Copy(encBytes1, 0, outBuf, 8, blockLen);
                return outBuf;
            }
        }

        // If total length <= 16, we're done.
        if (src.Length <= 16)
            return outBuf;

        // The rest from 16
        for (int i = 16; i < src.Length; i += 8)
        { 
            var prev = new byte[8];
            Array.Copy(src, i - 8, prev, 0, 8);

            iv = prev;
            iv = EncryptBlock(iv, subKeys1);
            iv = DecryptBlock(iv, subKeys2);
            iv = EncryptBlock(iv, subKeys3);

            int bytesLeft = src.Length - i;

            if (bytesLeft < 8)
            {
                // Final partial block
                var block = new byte[bytesLeft];
                Array.Copy(src, i, block, 0, bytesLeft);

                var keystreamTail = ((byte[])iv)[..bytesLeft];
                var encBytes = (byte[])(keystreamTail ^ new Bytes(block));
                Array.Copy(encBytes, 0, outBuf, i, bytesLeft);
            }
            else
            {
                var block = new byte[8];
                Array.Copy(src, i, block, 0, 8);

                var encBytes = (byte[])(iv ^ block);
                Array.Copy(encBytes, 0, outBuf, i, 8);
            }
        }

        return outBuf;
    }

    /// <summary>
    /// 3DES-ECB encryption with PKCS#7 padding (EDE sequence).
    /// </summary>
    private static Bytes EncryptEcb(Bytes data, Bytes key24)
    {
        if (key24.Length != 24)
            throw new ArgumentException("3DES key must be exactly 24 bytes. It is: " + key24.Length, nameof(key24));

        var splitKey = key24.NSplit(8);
        var subKeys1 = DesUtility.GenerateSubKeys(splitKey[0]);
        var subKeys2 = DesUtility.GenerateSubKeys(splitKey[1]);
        var subKeys3 = DesUtility.GenerateSubKeys(splitKey[2]);

        // Pad to 8-byte blocks (PKCS#7)
        var padded = DesUtility.AddPadding((byte[])data);
        var src = (byte[])padded;
        var outBuf = new byte[src.Length];

        for (int i = 0; i < src.Length; i += 8)
        {
            var block = new byte[8];
            Array.Copy(src, i, block, 0, 8);

            // E_K3(D_K2(E_K1(block)))
            Bytes enc = EncryptBlock(block, subKeys1);
            enc = DecryptBlock(enc, subKeys2);
            enc = EncryptBlock(enc, subKeys3);

            Array.Copy((byte[])enc, 0, outBuf, i, 8);
        }

        return outBuf;
    }

    /// <summary>
    /// 3DES-ECB decryption with strict PKCS#7 unpadding (inverse EDE sequence).
    /// </summary>
    private static Bytes DecryptEcb(Bytes data, Bytes key24)
    {
        if (key24.Length != 24)
            throw new ArgumentException("3DES key must be exactly 24 bytes. It is: " + key24.Length, nameof(key24));

        var src = (byte[])data;
        var outBuf = new byte[src.Length];

        var splitKey = key24.NSplit(8);
        var subKeys1 = DesUtility.GenerateSubKeys(splitKey[0]);
        var subKeys2 = DesUtility.GenerateSubKeys(splitKey[1]);
        var subKeys3 = DesUtility.GenerateSubKeys(splitKey[2]);

        for (int i = 0; i < src.Length; i += 8)
        {
            var block = new byte[8];
            Array.Copy(src, i, block, 0, 8);

            // D_K1(E_K2(D_K3(block)))
            Bytes enc = DecryptBlock(block, subKeys1);
            enc = EncryptBlock(enc, subKeys2);
            enc = DecryptBlock(enc, subKeys3);

            Array.Copy((byte[])enc, 0, outBuf, i, 8);
        }

        return DesUtility.RemovePadding(outBuf, lazy: false);
    }

    /// <summary>
    /// Single-block DES encrypt for 3DES, using a provided subkey schedule.
    /// Applies IP, 16 Feistel rounds with <paramref name="subKeys"/>, then IP⁻¹.
    /// </summary>
    private static Bytes EncryptBlock(Bytes block8, List<Bits> subKeys)
    {
        if (block8.Length != 8) throw new ArgumentException("Plaintext block must be 8 bytes.");

        // 1) IP (0-based)
        Bits dataBits = new(DesUtility.Permute(new Bits(block8).Data, DesUtility.IP0));

        // 2) Split L0 || R0
        Bits dataL = new(dataBits.Data[..32]);
        Bits dataR = new(dataBits.Data[32..]);

        // 3) 16 Feistel rounds
        for (int i = 0; i < 16; i++)
        {
            Bits f = DesUtility.TheFunction(dataR, subKeys[i]);
            Bits newL = dataR;
            Bits newR = dataL ^ f;
            dataL = newL;
            dataR = newR;
        }

        // 4) Swap and IP⁻¹
        Bits pre = new Bits(dataR.Data) + new Bits(dataL.Data);
        Bits c = new(DesUtility.Permute(pre.Data, DesUtility.IP_INV0));
        return c.ToBytes();
    }
    // private static Bytes EncryptBlock(ReadOnlySpan<byte> block8, List<Bits> subKeys)
    // {
    //     if (block8.Length != 8) throw new ArgumentException("Plaintext block must be 8 bytes.");
    //
    //     // 1) IP (0-based)
    //     Bits dataBits = new(DesUtility.Permute(new Bits(block8).Data, DesUtility.IP0));
    //
    //     // 2) Split L0 || R0
    //     Bits dataL = new(dataBits.Data[..32]);
    //     Bits dataR = new(dataBits.Data[32..]);
    //
    //     // 3) 16 Feistel rounds
    //     for (int i = 0; i < 16; i++)
    //     {
    //         Bits f = DesUtility.TheFunction(dataR, subKeys[i]);
    //         Bits newL = dataR;
    //         Bits newR = dataL ^ f;
    //         dataL = newL;
    //         dataR = newR;
    //     }
    //
    //     // 4) Swap and IP⁻¹
    //     Bits pre = new Bits(dataR.Data) + new Bits(dataL.Data);
    //     Bits c = new(DesUtility.Permute(pre.Data, DesUtility.IP_INV0));
    //     return c.ToBytes();
    // }

    /// <summary>
    /// Single-block DES decrypt for 3DES, using a provided subkey schedule (reverse order).
    /// Applies IP, 16 Feistel rounds with <paramref name="subKeys"/> in reverse, then IP⁻¹.
    /// </summary>
    private static Bytes DecryptBlock(Bytes block8, List<Bits> subKeys)
    {
        if (block8.Length != 8) throw new ArgumentException("Ciphertext block must be 8 bytes.");

        Bits bits = new(DesUtility.Permute(new Bits(block8).Data, DesUtility.IP0));
        Bits l = new(bits.Data[..32]);
        Bits r = new(bits.Data[32..]);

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

    /// <summary>
    /// 3DES-CBC decryption with strict PKCS#7 unpadding.
    /// </summary>
    private static Bytes DecryptCbc(Bytes ciphertext, Bytes key24, Bytes iv)
    {
        if (key24.Length != 24)
            throw new ArgumentException("3DES key must be exactly 24 bytes. It is: " + key24.Length, nameof(key24));
        if (iv.Length != 8)
            throw new ArgumentException("DES IV must be exactly 8 bytes.", nameof(iv));
        if (ciphertext.Length == 0 || (ciphertext.Length % 8) != 0)
            throw new ArgumentException("Ciphertext length must be a non-zero multiple of 8 bytes.", nameof(ciphertext));

        var splitKey = key24.NSplit(8);
        var subKeys1 = DesUtility.GenerateSubKeys(splitKey[0]);
        var subKeys2 = DesUtility.GenerateSubKeys(splitKey[1]);
        var subKeys3 = DesUtility.GenerateSubKeys(splitKey[2]);

        var src = (byte[])ciphertext;
        var outBuf = new byte[src.Length];

        for (int i = 0; i < src.Length; i += 8)
        {
            var block = new byte[8];
            Array.Copy(src, i, block, 0, 8);

            // D_K1(E_K2(D_K3(block))) then XOR with previous ciphertext (CBC)
            Bytes dec = DecryptBlock(block, subKeys1);
            dec = EncryptBlock(dec, subKeys2);
            dec = DecryptBlock(dec, subKeys3);
            dec ^= iv;
            iv = block;

            Array.Copy((byte[])dec, 0, outBuf, i, 8);
        }

        return DesUtility.RemovePadding(outBuf, lazy: false);
    }

    /// <summary>
    /// 3DES-CBC encryption with PKCS#7 padding.
    /// </summary>
    private static Bytes EncryptCbc(Bytes data, Bytes key24, Bytes iv)
    {
        if (key24.Length != 24)
            throw new ArgumentException("3DES key must be exactly 24 bytes. It is: " + key24.Length, nameof(key24));
        if (iv.Length != 8)
            throw new ArgumentException("DES IV must be exactly 8 bytes.", nameof(iv));

        var splitKey = key24.NSplit(8);
        var subKeys1 = DesUtility.GenerateSubKeys(splitKey[0]);
        var subKeys2 = DesUtility.GenerateSubKeys(splitKey[1]);
        var subKeys3 = DesUtility.GenerateSubKeys(splitKey[2]);

        // Pad to 8-byte blocks (PKCS#7)
        Bytes padded = DesUtility.AddPadding((byte[])data);
        var src = (byte[])padded;
        var outBuf = new byte[src.Length];

        for (int i = 0; i < src.Length; i += 8)
        {
            var block = new byte[8];
            Array.Copy(src, i, block, 0, 8);

            // CBC: XOR with previous ciphertext (or IV for the first block)
            block ^= i == 0 ? iv : new Bytes(outBuf[(i - 8)..i]);

            // E_K3(D_K2(E_K1(block)))
            Bytes enc = EncryptBlock(block, subKeys1);
            enc = DecryptBlock(enc, subKeys2);
            enc = EncryptBlock(enc, subKeys3);

            Array.Copy((byte[])enc, 0, outBuf, i, 8);
        }

        return outBuf;
    }

    /// <summary>
    /// 3DES-OFB decryption. Identical to encryption (stream XOR).
    /// </summary>
    private static Bytes DecryptOfb(Bytes data, Bytes key24, Bytes iv) => EncryptOfb(data, key24, iv);

    /// <summary>
    /// 3DES-OFB encryption (stream mode). No padding is added; the output length equals the input length.
    /// </summary>
    private static Bytes EncryptOfb(Bytes data, Bytes key24, Bytes iv)
    {
        if (key24.Length != 24)
            throw new ArgumentException("3DES key must be exactly 24 bytes. It is: " + key24.Length, nameof(key24));
        if (iv.Length != 8)
            throw new ArgumentException("DES IV must be exactly 8 bytes.", nameof(iv));

        var splitKey = key24.NSplit(8);
        var subKeys1 = DesUtility.GenerateSubKeys(splitKey[0]);
        var subKeys2 = DesUtility.GenerateSubKeys(splitKey[1]);
        var subKeys3 = DesUtility.GenerateSubKeys(splitKey[2]);

        // Stream mode: process full blocks, tail handled without padding.
        int offset = data.Length % 8;
        var src = (byte[])data;
        var outBuf = new byte[src.Length];

        for (int i = 0; i < src.Length; i += 8)
        {
            // Keystream = E_K3(D_K2(E_K1(IV/prev_keystream)))
            Bytes ks = EncryptBlock(iv, subKeys1);
            ks = DecryptBlock(ks, subKeys2);
            ks = EncryptBlock(ks, subKeys3);
            iv = ks; // advance OFB state

            if (i + 8 > src.Length && offset != 0)
            {
                var block = new byte[offset];
                Array.Copy(src, i, block, 0, offset);

                var encBytes = (byte[])(((byte[])ks)[..offset] ^ new Bytes(block));
                Array.Copy(encBytes, 0, outBuf, i, offset);
            }
            else
            {
                var block = new byte[8];
                Array.Copy(src, i, block, 0, 8);

                var encBytes = (byte[])(ks ^ block);
                Array.Copy(encBytes, 0, outBuf, i, 8);
            }
        }

        return outBuf;
    }
}