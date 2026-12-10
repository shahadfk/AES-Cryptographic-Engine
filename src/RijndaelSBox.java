    /**
     *
     *  Rijndael S-Box and Inverse S-Box Implementation
     *
     *
     *  methods in this class provide finite field operations in GF(2^8):
     *      -    Multiplication in GF(2^8)
     *      -    Multiplicative inverse in GF(2^8)
     *      -    Affine Transformation
     *      -    Inverse Affine Transformation
     *
     *   S-box (Substitution Box) usage:
     *      -   SubByte layer of encryption
     *      -   InvSubByte layer of decryption
     *      -   SubWord layer of Key Expansion
     *
     *   References:
     *      -  Daemen, Joan & Rijmen, Vincent. (1998). The Block Cipher Rijndael.
     *         Lecture Notes in Computer Science - LNCS. 1820. 277-284. 10.1007/10721064_26.
     *
     *      -  National Institute of Standards and Technology (NIST). (2001).
     *         Advanced Encryption Standard (AES). FIPS PUB 197.
     *
     *
     *
     *
     */

public class RijndaelSBox {


        // Rijndael S-Box
        public static byte rijndaelSBox(int x) {
            int inv = gfInverse(x & 0xFF);   // multiplicative inverse in GF(2^8)
            return (byte) affineTransformation(inv);  // Affine transformation
        }


        // Inverse Rijndael S-Box
        public static byte invRijndaelSBox(int x) {
            int invAffine = invAffineTransformation(x & 0xFF);   //  inverse Affine transformation
            return (byte) gfInverse(invAffine);   // multiplicative inverse in GF(2^8)
        }



        /**
         * Multiplication in GF(2^8)
         *
         * @param a first byte
         * @param b second byte
         * @return a * b in GF(2^8)
         *
         * NOTE:
         *  -   AES irreducible polynomial x^8 + x^4 + x^3 + x + 1 (0x11B)
         *  -   Addition in GF(2) is XOR
         */
        public static int gfMultiplication(int a, int b) {
            int result = 0;

            for (int i = 0; i < 8; i++) {
                // If the current LSB of b is 1, XOR a with the result
                if ((b & 1) != 0) {
                    result ^= a;
                }

                // Check if a will overflow beyond 8 bits when shifted
                boolean overflow = (a & 0x80) != 0;
                a = (a << 1) & 0xFF;  // Multiply by x (shift left)

                // if overflow occurred, perform polynomial reduction
                // by XORing a with 0x1B (0x11B mod 256 = 0x1B)
                if (overflow) a ^= 0x1B;

                // move to the next bit
                b >>>= 1;
            }
            return result;
        }



        /**
         *  Computes the multiplicative inverse in GF(2^8)
         *
         * @param a byte (0 - 255)
         * @return multiplicative inverse in GF(2^8)
         *
         * NOTE:
         *  -   AES field has 256 values (0–255), only 255 of them are non-zero and have inverses.
         *
         *  -   Every non-zero element raised to the power of 255 equals 1 (a^255 = 1), it's a rule of finite fields.
         *
         *  -   To find the inverse of a:
         *               We want x such that: a * x = 1
         *               we know that a^255 = 1
         *               therefore, a * a^254 = a^255
         *               (taking one from a^255  (a^255 - 1 = a^254))
         *               a has an exponent of 1, but we don't have to write it
         *               so a^1 * a^254 = a^255
         *               (this is the inverse and this is why we use a^254).
         *
         *       Think of it like a circle with 255 positions:
         *       If you walk 255 steps, you return to your starting point --> 1
         *       If you walk 254 steps, you're one step away from the start (full wrap-around) --> 255
         *       (that one step away before wrapping around to the start is the inverse)
         *
         */
        public static int gfInverse(int a) {
            if (a == 0) return 0; // 0 has no multiplicative inverse

            int result = 1;
            int base = a;
            int exponent = 254; // Since a^(2^8 - 2) = inverse

            while (exponent > 0) {

                // checks the LSB, if the LSB = 1,
                // then multiply the result by the current base
                if ((exponent & 1) != 0) {
                    result = gfMultiplication(result, base);
                }

                // Square the base for the next bit
                base = gfMultiplication(base, base);

                // Shift exponent right by 1 (divides exponent by 2)
                exponent >>>= 1;
            }
            return result;
        }



        /**
         *  AES Affine transformation:
         *
         *          b = A * x XOR 0x63
         *
         *  where:
         *       -   A is the 8x8 matrix (matrix multiplication)
         *       -   0x63 (0110 0011) is the affine constant (constant addition)
         *
         */
        public static int affineTransformation(int x) {
            int result = 0;
            int constant = 0x63; // Affine constant

            // Affine transformation formula:
            // b_i =  x_i  XOR  x_(i+4 mod 8)  XOR  x_(i+5 mod 8)  XOR  x_(i+6 mod 8)  XOR  x_(i+7 mod 8)  XOR c_i
            for (int i = 0; i < 8; i++) {

                int bit =
                        ((x >>> i) & 1) ^                    // x_i
                                ((x >>> ((i + 4) & 7)) & 1) ^       // x_(i+4 mod 8)
                                ((x >>> ((i + 5) & 7)) & 1) ^      // x_(i+5 mod 8)
                                ((x >>> ((i + 6) & 7)) & 1) ^     // x_(i+6 mod 8)
                                ((x >>> ((i + 7) & 7)) & 1) ^    // x_(i+7 mod 8)
                                ((constant >>> i) & 1);         // c_i (0x63)

                result |= (bit << i);  // set bit i
            }

            return result & 0xFF;   // ensure 8-bit output (0 - 255)
        }



        /**
         *  AES Inverse Affine transformation:
         *
         *          x = A^-1  *  b  XOR  0x05
         *
         *  where:
         *       -   A^-1 is the inverse 8x8 matrix (matrix multiplication)
         *       -   0x05 (0000 0101) is the inverse affine constant (constant addition)
         *
         */
        public static int invAffineTransformation(int b) {
            int result = 0;
            int constant = 0x05; // inverse Affine constant (0000 0101)

            // Inverse affine formula:
            // x_i = b_(i+2 mod 8)  XOR  b_(i+5 mod 8)  XOR  b_(i+7 mod 8)  XOR  d_i
            for (int i = 0; i < 8; i++) {

                int bit =
                        ((b >>> ((i + 2) & 7)) & 1) ^       // b_(i+2 mod 8)
                                ((b >>> ((i + 5) & 7)) & 1) ^      // b_(i+5 mod 8)
                                ((b >>> ((i + 7) & 7)) & 1) ^     // b_(i+7 mod 8)
                                ((constant >>> i) & 1);          // d_i (0x05)

                result |= (bit << i);  // set bit i
            }

            return result & 0xFF;    // ensure 8-bit output (0 - 255)
        }


    }

