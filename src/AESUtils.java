import java.nio.charset.StandardCharsets;
import java.io.*;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.Arrays;


public class AESUtils {

    public enum AESMode {
        ECB,
        CBC,
        CTR
    }


        // PKCS7 Padding
        public static byte[] pkcs7Pad(byte[] data) {
            if(data == null ){
                throw new IllegalArgumentException("Invalid input");
            }

            // the number of needed padding bytes = padding value
            // if 7 padding bytes needed,
            // padding value = 07 07 07 07 07 07 07
            // Note: if the data length is multiple of 16, PKCS7 will add a full 16 byte block.
            int padding = 16 - (data.length % 16);
            byte[] padded = new byte[data.length + padding];

            System.arraycopy(data, 0, padded, 0, data.length);
            for (int i = data.length; i < padded.length; i++){
                padded[i] = (byte) padding;    // pad position [i] with padding value
            }

            return padded;  // return padded array
        }


        // PKCS7 Unpadding
        public static byte[]  pkcs7Unpad(byte[] data){
            if(data == null || data.length == 0 || data.length % 16 != 0){
                throw new IllegalArgumentException("Invalid input");
            }
            // checks the last byte in the block
            // the last byte tells how many padding bytes we have
            // if last byte was 07,
            // then padding = 7, last 7 bytes are removed.
            int padding = data[data.length - 1] & 0xFF;

            if (padding < 1 || padding > 16){
                throw new IllegalArgumentException("Invalid PKCS7 padding");
            }

            for (int i = data.length - padding; i < data.length; i++){
                if ((data[i] & 0xFF) != padding){
                    throw new IllegalArgumentException("Invalid PKCS7 padding");
                }
            }

            return Arrays.copyOf(data, data.length - padding);  // return unpadded array
        }


        // Generates a random 16 byte value (used as IV in CBC and as a nonce/counter start for CTR)
        public static byte[] generateIV(){
            byte[] iv = new byte[16];
            new SecureRandom().nextBytes(iv);
            return iv;
        }


        // converts String into bytes
        public static byte[] stringToByte(String message){
            return message.getBytes(StandardCharsets.UTF_8);
        }


        // converts bytes into String
        public static String bytesToString(byte[] data){
            return new String(data, StandardCharsets.UTF_8);
        }


        // converts array of bytes into hexadecimal String
        public static String toHex(byte[] data){
            StringBuilder sb = new StringBuilder();
            for (byte b : data){
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        }


        // converts from hex String to bytes array
        public static byte[] hexToBytes(String hex) {
            int len = hex.length();
            if (len % 2 != 0)
                throw new IllegalArgumentException("Hex string must have even length");
            byte[] result = new byte[len / 2];
            for (int i = 0; i < len; i += 2) {
                int high = Character.digit(hex.charAt(i), 16);
                int low = Character.digit(hex.charAt(i + 1), 16);
                if (high == -1 || low == -1)
                    throw new IllegalArgumentException("Invalid hex character");
                result[i / 2] = (byte) ((high << 4) + low);
            }
            return result;
        }

        /**
         *  Encrypts A File and writes the ciphertext into a file.
         *
         * File format:
         *  -   ECB: ciphertext only
         *  -   CBC: IV (16 bytes) + ciphertext
         *  -   CTR: nonceCounter (16 bytes) + ciphertext
         */
        public static void encryptFile(String inputFile, String outputFile, byte[] key, AESMode mode) throws IOException {
            byte [] data = Files.readAllBytes(Path.of(inputFile));
            AESCipher aes = new AESCipher();
            byte[] result;

            switch (mode) {
                case ECB -> {
                    result = aes.encryptEcbPkcs7(data, key);
                }
                case CBC -> {
                    byte[] iv = AESUtils.generateIV();
                    byte[] ciphertext =  aes.encryptCbcPkcs7(data, key, iv);

                    result = new byte[16 + ciphertext.length];
                    System.arraycopy(iv, 0, result, 0, 16);
                    System.arraycopy(ciphertext, 0, result, 16, ciphertext.length);
                }
                case CTR -> {
                    byte[] nonceCounter = AESUtils.generateIV();
                    byte[] ciphertext = aes.ctrMode(data, key, nonceCounter);

                    result = new byte[16 + ciphertext.length];
                    System.arraycopy(nonceCounter, 0, result, 0, 16);
                    System.arraycopy(ciphertext, 0, result, 16, ciphertext.length);
                }
                default -> throw new IllegalArgumentException("unsupported mode");
            }

            Files.write(Path.of(outputFile), result);
        }

        // Decrypts A File and writes the plaintext into a file.
        public static void decryptFile(String inputFile, String outputFile, byte[] key, AESMode mode) throws IOException {
            byte [] data = Files.readAllBytes(Path.of(inputFile));
            AESCipher aes = new AESCipher();
            byte[] plaintext;

            switch (mode) {
                case ECB -> {
                    plaintext = aes.decryptEcbPkcs7(data, key);
                }
                case CBC -> {
                    byte[] iv = Arrays.copyOfRange(data, 0, 16);
                    byte[] ciphertext =  Arrays.copyOfRange(data, 16, data.length);

                    plaintext = aes.decryptCbcPkcs7(ciphertext, key, iv);

                }
                case CTR -> {
                    byte[] nonceCounter = Arrays.copyOfRange(data, 0, 16);
                    byte[] ciphertext = Arrays.copyOfRange(data, 16, data.length);

                    plaintext = aes.ctrMode(ciphertext, key, nonceCounter);
                }
                default -> throw new IllegalArgumentException("unsupported mode");
            }

            Files.write(Path.of(outputFile), plaintext);
        }



    }

