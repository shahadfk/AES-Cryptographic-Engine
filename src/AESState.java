/**
 *
 *  AES State transformations Implementation
 *
 *
 *  methods in this class provide the internal layers of each AES round:
 *      -    Add Round Key
 *      -    Substitute Byte
 *      -    Inverse Substitute Byte
 *      -    Shift-Rows
 *      -    Inverse Shift-Rows
 *      -    Mix Column
 *      -    Inverse Mix Column
 *
 *
 *   References:
 *      -  Daemen, Joan & Rijmen, Vincent. (1998). The Block Cipher Rijndael.
 *         Lecture Notes in Computer Science - LNCS. 1820. 277-284. 10.1007/10721064_26.
 *
 *      -  National Institute of Standards and Technology (NIST). (2001).
 *         Advanced Encryption Standard (AES). FIPS PUB 197.
 *
 *
 */

public class AESState {

        // AES state (16 byte), "final" to prevent reassignment but contents are mutable
        private final byte[] state;
        private final byte[] temp;
        private final int[] column;


        //  MixColumns constant matrix for encryption
        private static final int[][] MIXCOL_MATRIX_ENC = {
                {2, 3, 1, 1},
                {1, 2, 3, 1},
                {1, 1, 2, 3},
                {3, 1, 1, 2},
        };


        //  MixColumns constant matrix for decryption
        private static final int[][] MIXCOL_MATRIX_DEC = {
                {0x0E, 0x0B, 0x0D, 0x09},
                {0x09, 0x0E, 0x0B, 0x0D},
                {0x0D, 0x09, 0x0E, 0x0B},
                {0x0B, 0x0D, 0x09, 0x0E}
        };


        // Constructor
        public AESState(byte[] input) {
            if (input == null || input.length != 16){
                throw new IllegalArgumentException("The input has to be 16 bytes");
            }
            this.state = input.clone();
            this.temp = new byte[16];
            this.column = new int[4];
        }


        // Returns a copy of the current state
        public byte[] getState() {
            return state.clone();
        }


        // Overwrites the current state with the provided input
        public void setState(byte[] input) {
            if (input == null || input.length != 16){
                throw new IllegalArgumentException("The input has to be 16 bytes");
            }
            System.arraycopy(input, 0, state, 0, 16);
        }



        // XORs the current state with the round key
        public void addRoundKey(byte[] roundKey) {
            if (roundKey == null || roundKey.length != 16 ){
                throw new IllegalArgumentException("The round key has to be 16 bytes");
            }
            for (int i = 0; i < 16; i++) {
                this.state[i] ^= roundKey[i];
            }
        }



        // Performs Byte substitution on the state
        public void applySubByte(boolean inverse) {
            for (int i = 0; i < 16; i++) {
                int b = this.state[i] & 0xFF;  // convert a signed byte to unsigned
                this.state[i] = inverse ? RijndaelSBox.invRijndaelSBox(b)  // inverse s-box
                        : RijndaelSBox.rijndaelSBox(b);   //  s-box
            }
        }


        //  Wrapper method - Byte substitution (Encryption)
        public void subByte() {
            applySubByte(false);
        }

        //  Wrapper method - inverse Byte substitution (Decryption)
        public void invSubByte() {
            applySubByte(true);
        }


        //  Performs Shift Rows on the state
        public void applyShiftRows(boolean inverse) {

            // Iterate over the 4 rows
            for (int row = 0; row < 4; row++) {

                //  Iterate over each column in the row
                for (int col = 0; col < 4; col++) {

                    // Determine the source column in the original state for this target column.
                    // Left shift by row index for ShiftRows (encryption),
                    // Right shift by row index for inverse ShiftRows (decryption).
                    // Adding 4 (before % 4) ensures the result is non-negative for right shifts,
                    // Mod 4 wraps the shift around within the row.
                    int srcCol = inverse ? (col - row + 4) % 4 : (col + row) % 4;

                    // Copy the shifted bytes from the state into the temp array
                    temp[col * 4 + row] = state[srcCol * 4 + row];
                }
            }
            // Update the state with the shifted bytes
            System.arraycopy(temp, 0, this.state, 0, 16);
        }


        //  Wrapper method - Shift Rows (Encryption)
        public void shiftRows() {
            applyShiftRows(false);
        }

        // Wrapper method - inverse Shift Rows (Decryption)
        public void invShiftRows() {
            applyShiftRows(true);
        }



        // Performs Mix Columns on the state
        public void applyMixCol(int[][] matrix) {

            for (int col = 0; col < 4; col++) {

                //Load the current column into a reusable buffer
                for (int row = 0; row < 4; row++) {
                    column[row] = state[row + 4 * col] & 0xFF;
                }

                // Multiply the matrix by the column in GF(2^8)
                for (int row = 0; row < 4; row++) {
                    int result = 0;
                    for (int i = 0; i < 4; i++) {
                        result ^= RijndaelSBox.gfMultiplication(matrix[row][i], column[i]);
                    }
                    temp[row + 4 * col] = (byte) result;
                }
            }

            System.arraycopy(temp, 0, state, 0, 16);
        }



        // Wrapper method - Mix Columns (Encryption)
        public void mixCol() {
            applyMixCol(MIXCOL_MATRIX_ENC);
        }

        // Wrapper method - inverse Mix Columns (Decryption)
        public void invMixCol() {
            applyMixCol(MIXCOL_MATRIX_DEC);
        }



    }


