import java.util.Arrays;

/**
 *
 *  AES Cipher Implementation
 *  Methods in this class provide Encryption and Decryption.
 *
 *
 *  Supported key sizes:
 *      -   AES-128
 *      -   AES-192
 *      -   AES-256
 *
 *  Supported modes of operation:
 *      -   Electronic Codebook Mode (ECB)
 *      -   Cipher Block Chaining Mode (CBC)
 *      -   Counter Mode (CTR)
 *
 *
 *   References:
 *      -  Daemen, Joan & Rijmen, Vincent. (1998). The Block Cipher Rijndael.
 *         Lecture Notes in Computer Science - LNCS. 1820. 277-284. 10.1007/10721064_26.
 *
 *      -  National Institute of Standards and Technology (NIST). (2001).
 *         Advanced Encryption Standard (AES). FIPS PUB 197.
 *
 */

public class AESCipher {

    /**
     *  Encrypts a single block (16 Bytes).
     *
     * @param input plaintext block (16 Bytes)
     * @param expandedKeys AES expanded key
     * @return ciphertext block (16 Bytes)
     *
     */
    public byte[] encryptBlock(byte[] input, byte[] expandedKeys){
        if (input.length != 16){
            throw new IllegalArgumentException("The input has to be 16 bytes");
        }
        byte[] block = Arrays.copyOf(input, 16);
        encryptBlockInPlace(block, expandedKeys);
        return block;
    }


    /**
     *  Decrypts a single block (16 Bytes).
     *
     * @param input ciphertext block (16 Bytes)
     * @param expandedKeys AES expanded key
     * @return plaintext block (16 Bytes)
     *
     */
    public byte[] decryptBlock(byte[] input, byte[] expandedKeys){
        if (input.length != 16){
            throw new IllegalArgumentException("The input has to be 16 bytes");
        }
        byte[] block = Arrays.copyOf(input, 16);
        decryptBlockInPlace(block, expandedKeys);
        return block;
    }


    /**
     * Encrypts a single block (16 Bytes) in-place.
     *
     *  This method performs the full AES round transformation and
     *  the input block gets overwritten with the ciphertext.
     *
     * @param block plaintext block (16 Bytes), gets overwritten with ciphertext.
     * @param expandedKeys AES expanded key
     *
     */
    public void encryptBlockInPlace(byte[] block, byte[] expandedKeys) {
        if (block.length != 16) {
            throw new IllegalArgumentException("The block has to be 16 bytes");
        }
        int numberOfRounds = roundsFromExpandedKey(expandedKeys);
        AESState state= new AESState(block);

        byte[] roundKey = new byte[16];
        System.arraycopy(expandedKeys, 0, roundKey, 0, 16);
        state.addRoundKey(roundKey);    //  Initial AddRoundKey

        int index = 16;

        // Main rounds: SubBytes    ->   ShiftRows    ->    MixColumns  ->     AddRoundKey
        for (int round = 1; round <= numberOfRounds - 1 ; round++) {
            System.arraycopy(expandedKeys, index, roundKey, 0, 16);
            state.subByte();
            state.shiftRows();
            state.mixCol();
            state.addRoundKey(roundKey);

            index += 16;
        }

        // Final round, no MixColumns
        System.arraycopy(expandedKeys, index, roundKey, 0, 16);
        state.subByte();
        state.shiftRows();
        state.addRoundKey(roundKey);

        byte[] output = state.getState();
        System.arraycopy(output, 0, block, 0, 16);
    }



    /**
     * Decrypts a single block (16 Bytes) in-place.
     *
     *  Inverse AES rounds are applied and
     *  the input block gets overwritten with the plaintext.
     *
     * @param block ciphertext block (16 Bytes), gets overwritten with plaintext.
     * @param expandedKeys AES expanded key
     *
     */
    public void decryptBlockInPlace(byte[] block, byte[] expandedKeys) {
        if (block.length != 16) {
            throw new IllegalArgumentException("The block has to be 16 bytes");
        }
        int numberOfRounds = roundsFromExpandedKey(expandedKeys);
        AESState state= new AESState(block);

        byte[] roundKey = new byte[16];
        int index = 16 * numberOfRounds;
        System.arraycopy(expandedKeys, index, roundKey, 0, 16);
        state.addRoundKey(roundKey);    //  Initial AddRoundKey using last round key

        // Inverse main rounds: InvShiftRows   ->  InvSubBytes  ->   InvAddRoundKey  ->   InvMixColumns
        for (int round = numberOfRounds - 1; round >= 1; round--) {
            index -= 16;

            System.arraycopy(expandedKeys, index, roundKey, 0, 16);
            state.invShiftRows();
            state.invSubByte();
            state.addRoundKey(roundKey);
            state.invMixCol();
        }

        // Final inverse round, no InvMixColumns
        System.arraycopy(expandedKeys, 0, roundKey, 0, 16);
        state.invShiftRows();
        state.invSubByte();
        state.addRoundKey(roundKey);

        byte[] output = state.getState();
        System.arraycopy(output, 0, block, 0, 16);
    }


    /**
     * AES encryption using ECB mode with PKCS7 padding.
     *
     *  WARNING:
     *  ECB mode is insecure because identical plaintext blocks encrypt to identical ciphertext blocks,
     *  which reveals pattern in the data.
     *
     */
    public byte[] encryptEcbPkcs7(byte[] plaintext, byte[] key) {

        // Apply PKCS7 padding
        byte[] padded = AESUtils.pkcs7Pad(plaintext);
        byte[] ciphertext = new byte[padded.length];
        byte[] expandedKeys = new AESKeyScheduler(key).generateKeys();
        byte[] block = new byte[16];

        // Process each 16-byte block Independently
        for (int i = 0; i < padded.length; i += 16) {
            System.arraycopy(padded, i, block, 0, 16);
            encryptBlockInPlace(block, expandedKeys);
            System.arraycopy(block, 0, ciphertext, i, 16);
        }
        return ciphertext;
    }


    /**
     * AES decryption using ECB mode with PKCS7 padding removal.
     *
     *  WARNING:
     *  ECB mode is insecure because identical plaintext blocks encrypt to identical ciphertext blocks,
     *  which reveals patterns in the data.
     *
     */
    public byte[] decryptEcbPkcs7(byte[] ciphertext, byte[] key) {
        if(ciphertext.length % 16 != 0) {
            throw new IllegalArgumentException("The ciphertext has to be multiples of 16 ");
        }
            byte[] expandedKeys = new AESKeyScheduler(key).generateKeys();
            byte[] padded = new byte[ciphertext.length];
            byte[] block = new byte[16];

            // Process each 16-byte block Independently
            for (int i = 0; i < ciphertext.length; i += 16) {
                System.arraycopy(ciphertext, i, block, 0, 16);
                decryptBlockInPlace(block, expandedKeys);
                System.arraycopy(block, 0, padded, i, 16);
            }

            return AESUtils.pkcs7Unpad(padded); //  Unpadded
    }

    /**
     * AES encryption using CBC mode with PKCS7 padding.
     *
     * Requirements:
     *      -   IV must be 16 bytes
     *      -   IV must be random and unpredictable
     *
     * CBC encryption formula:
     *      C_1 = Ek(p_1  XOR  IV)
     *      C_i = Ek(p_i  XOR  C_(i-1))
     *
     */
    public byte[] encryptCbcPkcs7(byte[] plaintext, byte[] key, byte[] iv) {
        if (iv.length != 16) {
            throw new IllegalArgumentException("The IV has to be 16 bytes");
        }

        // Apply PKCS7 padding
        byte[] padded = AESUtils.pkcs7Pad(plaintext);
        byte[] ciphertext = new byte[padded.length];
        byte[] expandedKeys = new AESKeyScheduler(key).generateKeys();
        byte[] prev = Arrays.copyOf(iv, 16);
        byte[] block = new byte[16];

        for (int i = 0; i < padded.length; i += 16) {
            System.arraycopy(padded, i, block, 0, 16);

            //  XOR plaintext block with previous ciphertext block (or IV for 1st block)
            for (int j = 0; j < 16; j++) {
                block[j] ^= prev[j];
            }

            encryptBlockInPlace(block, expandedKeys);
            System.arraycopy(block, 0, ciphertext, i, 16);  // update ciphertext block
            System.arraycopy(block, 0, prev, 0, 16);
        }
        return ciphertext;
    }


    /**
     * AES decryption using CBC mode with PKCS7 padding removal.
     *
     * CBC decryption formula:
     *      p_1 = Dk(C_1)  XOR  IV
     *      p_i = Dk(C_i)  XOR  C_(i-1)
     *
     */
    public byte[] decryptCbcPkcs7(byte[] ciphertext, byte[] key, byte[] iv) {
        if(iv.length != 16) {
            throw new IllegalArgumentException("The IV has to be 16 bytes");
        }
        if (ciphertext.length % 16 != 0) {
            throw new IllegalArgumentException("The ciphertext has to be multiples of 16 ");
        }

        byte[] expandedKeys = new AESKeyScheduler(key).generateKeys();
        byte[] padded = new byte[ciphertext.length];

        byte[] prev = Arrays.copyOf(iv, 16);
        byte[] ciphertextBlock = new byte[16];
        byte[] plaintextBlock = new byte[16];

        for(int i = 0; i < ciphertext.length; i += 16) {
            System.arraycopy(ciphertext, i, ciphertextBlock, 0, 16);
            System.arraycopy(ciphertextBlock, 0, plaintextBlock, 0, 16);
            decryptBlockInPlace(plaintextBlock, expandedKeys);  // Decrypt current ciphertext block

            //  XOR plaintext block with previous ciphertext block (or IV for 1st block)
            for(int j = 0; j < 16; j++) {
                plaintextBlock[j] ^= prev[j];
            }

            System.arraycopy(plaintextBlock, 0, padded, i, 16);
            System.arraycopy(ciphertextBlock, 0, prev, 0, 16);
        }
        return AESUtils.pkcs7Unpad(padded);
    }


    /**
     * AES Counter mode.
     * CTR mode encryption and decryption operations are identical.
     *
     * @param nonceCounter must be unique for each encryption using the same key.
     * Reusing the same nonceCounter with the same key breaks security.
     *
     */
    public byte[] ctrMode(byte[] message, byte[] key, byte[] nonceCounter) {
        if (nonceCounter.length != 16) {
            throw new IllegalArgumentException("nonceCounter has to be 16 bytes");
        }

        byte[] expandedKeys = new AESKeyScheduler(key).generateKeys();
        byte[] output = new byte[message.length];

        byte[] counter = Arrays.copyOf(nonceCounter, 16);
        byte[] keystream = new byte[16];

        for (int i = 0; i < message.length; i += 16) {
            System.arraycopy(counter, 0, keystream, 0, 16);
            encryptBlockInPlace(keystream, expandedKeys);

            int blockLength = Math.min(16, message.length - i);

            for (int j = 0; j < blockLength; j++) {
                output[i + j] = (byte) (keystream[j] ^ message[i + j]);
            }

            incrementCounter(counter);
        }
        return output;
    }

    // Increments the counter (used in CTR mode)
    private static void incrementCounter(byte[] counter){
        for (int i = 15; i >= 0; i--){
            counter[i]++;
            if(counter[i] != 0){
                break;
            }
        }
    }


    // Returns the number of AES rounds based on the expanded key length
    private static int roundsFromExpandedKey(byte[] expandedKeys) {
        if (expandedKeys == null) {
            throw new IllegalArgumentException("expandedKeys CANNOT be null");
        }
        return switch (expandedKeys.length){
            case 176 -> 10;
            case 208 -> 12;
            case 240 -> 14;
            default -> throw new IllegalArgumentException("The expanded key has to be 176, 208, or 240 bytes");
        };
    }

}
