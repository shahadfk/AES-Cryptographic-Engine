/**
 *
 *  AES Key Scheduling Implementation.
 *
 *  supported key sizes:
 *      -   AES-128
 *      -   AES-192
 *      -   AES-256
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

public class AESKeyScheduler {

    private final byte[] key;

    // Constructor
    public AESKeyScheduler(byte[] key) {
        if (key.length != 16 && key.length != 24 && key.length != 32)
            throw new IllegalArgumentException("The key has to be 16, 24, or 32 bytes");
        this.key = key.clone();
    }


    // Generates the expanded keys
    public byte[] generateKeys() {
        int keySizeWords = key.length / 4; // 4, 6, 8 words

        int numberOfRounds = switch (key.length) {
            case 16 -> 10;
            case 24 -> 12;
            case 32 -> 14;
            default -> throw new IllegalArgumentException("incorrect key length");
        };

        int numberOfBytes = 16 * (numberOfRounds + 1); // 176 , 208 , 240 bytes
        byte[] expandedKey = new byte[numberOfBytes];
        byte[] temp = new byte[4];

        // store initial key
        System.arraycopy(this.key, 0, expandedKey, 0, this.key.length);

        int position = this.key.length;
        int round = 1;

        while (position < numberOfBytes) {
            System.arraycopy(expandedKey, position - 4, temp, 0, 4);
            int i = position / 4;

            if (i % keySizeWords == 0) {
                temp = gFunction(temp, round++);
            }
            else if (keySizeWords == 8 && (i % keySizeWords) == 4) {
                temp = subWord(temp); //AES-256 special case
            }

            for (int j = 0; j < 4; j++) {
                expandedKey[position] = (byte) (expandedKey[position - 4 * keySizeWords] ^ temp[j]);
                position++;
            }
        }
        return expandedKey;
    }


    // g Function: RotWord -> SubWord -> Rcon
    private static byte[] gFunction(byte[] word, int round) {
        byte[] out = new byte[4];

        // RotWord - performs one-byte left shift on a word
        for (int i = 0; i < 4; i++) {
            out[i] = word[(i + 1) % 4];
        }

        // SubWord - performs Byte substitution using S-box
        for (int i = 0; i < 4; i++) {
            out[i] = (byte) RijndaelSBox.rijndaelSBox(out[i] & 0xFF);
        }

        // Rcon - XOR with round constant
        out[0] ^= (byte) computeRcon(round);

        return out;
    }


    // computes the round constant for each round
    private static int computeRcon(int round) {
        int rcon = 0x01;  // 1st round constant
        for (int i = 1; i < round; i++) {
            rcon = RijndaelSBox.gfMultiplication(rcon, 0x02);  // multiply by 2 in GF(2^8)
        }
        return rcon;
    }


    // Applies S-box on each byte
    private static byte[] subWord(byte[] word) {
        byte[] output = new byte[4];

        for (int i = 0; i < 4; i++) {
            output[i] = (byte) RijndaelSBox.rijndaelSBox(word[i] & 0xFF);
        }
        return output;
    }
}








