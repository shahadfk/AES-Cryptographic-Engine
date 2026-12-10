import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.SecureRandom;
import java.util.Arrays;

public class Main {

    private static final SecureRandom rnd = new SecureRandom();

    public static void main(String[] args) throws Exception {
        System.out.println("=== AES Self-Test (Custom vs Java Crypto) ===");

        testKnownAnswer_AES128_Block();
        testRandomRoundtrip_AllModes();
        testCrossCheck_WithJava_AllModes();
        testTamperBehavior_CBC_vs_CTR();
        testKnownAnswer_AES192_Block();
        testKnownAnswer_AES256_Block();

        testInvalidPaddingCases();

        testFileRoundtrip_AllModes();

        System.out.println("✅ ALL TESTS PASSED");


    }

    // ------------------------------------------------------------
    // 1) Known-answer test (AES-128 block) - validates core AES + key schedule
    // Vector: key=000102...0f, pt=001122...ff, ct=69c4e0...c55a (FIPS-197)
    // ------------------------------------------------------------
    private static void testKnownAnswer_AES128_Block() {
        AESCipher aes = new AESCipher();

        byte[] key = hex("000102030405060708090a0b0c0d0e0f");
        byte[] pt  = hex("00112233445566778899aabbccddeeff");
        byte[] exp = hex("69c4e0d86a7b0430d8cdb78070b4c55a");

        byte[] expanded = new AESKeyScheduler(key).generateKeys();
        byte[] ct = aes.encryptBlock(pt, expanded);
        assertEq("KAT AES-128 encryptBlock", exp, ct);

        byte[] dec = aes.decryptBlock(ct, expanded);
        assertEq("KAT AES-128 decryptBlock", pt, dec);

        System.out.println("OK: Known-answer AES-128 block");
    }

    // ------------------------------------------------------------
    // 2) Random roundtrip for ECB/CBC/CTR across many lengths
    // ------------------------------------------------------------
    private static void testRandomRoundtrip_AllModes() {
        AESCipher aes = new AESCipher();

        for (int t = 0; t < 200; t++) {
            byte[] key = randBytes(16);

            int len = rnd.nextInt(5000); // 0..4999
            byte[] msg = randBytes(len);

            // ECB
            byte[] ecb = aes.encryptEcbPkcs7(msg, key);
            byte[] decEcb = aes.decryptEcbPkcs7(ecb, key);
            assertEq("ECB roundtrip len=" + len, msg, decEcb);

            // CBC
            byte[] iv = randBytes(16);
            byte[] cbc = aes.encryptCbcPkcs7(msg, key, iv);
            byte[] decCbc = aes.decryptCbcPkcs7(cbc, key, iv);
            assertEq("CBC roundtrip len=" + len, msg, decCbc);

            // CTR (same function for encrypt/decrypt)
            byte[] nc = randBytes(16);
            byte[] ctr = aes.ctrMode(msg, key, nc);
            byte[] decCtr = aes.ctrMode(ctr, key, nc);
            assertEq("CTR roundtrip len=" + len, msg, decCtr);
        }

        System.out.println("OK: Random roundtrip ECB/CBC/CTR");
    }

    // ------------------------------------------------------------
    // 3) Cross-check your output matches javax.crypto for each mode
    // ECB/CBC use PKCS5Padding (equivalent to PKCS7 for AES block size)
    // CTR uses NoPadding
    // ------------------------------------------------------------
    private static void testCrossCheck_WithJava_AllModes() throws Exception {
        AESCipher aes = new AESCipher();

        for (int t = 0; t < 100; t++) {
            byte[] key = randBytes(16);
            byte[] msg = randBytes(rnd.nextInt(2048));

            // ECB
            byte[] myEcb = aes.encryptEcbPkcs7(msg, key);
            byte[] jEcb = jceEncrypt("AES/ECB/PKCS5Padding", key, null, msg);
            assertEq("ECB vs JCE", jEcb, myEcb);

            // CBC
            byte[] iv = randBytes(16);
            byte[] myCbc = aes.encryptCbcPkcs7(msg, key, iv);
            byte[] jCbc = jceEncrypt("AES/CBC/PKCS5Padding", key, iv, msg);
            assertEq("CBC vs JCE", jCbc, myCbc);

            // CTR
            byte[] nc = randBytes(16);
            byte[] myCtr = aes.ctrMode(msg, key, nc);
            byte[] jCtr = jceEncrypt("AES/CTR/NoPadding", key, nc, msg);
            assertEq("CTR vs JCE", jCtr, myCtr);
        }

        System.out.println("OK: Cross-check with javax.crypto (ECB/CBC/CTR)");
    }

    // ------------------------------------------------------------
    // 4) Tamper behavior demo: CBC typically breaks padding; CTR flips plaintext bits
    // (Not a "pass/fail" on padding, but we verify output changes after tamper)
    // ------------------------------------------------------------
    private static void testTamperBehavior_CBC_vs_CTR() {
        AESCipher aes = new AESCipher();

        byte[] key = randBytes(16);
        byte[] msg = randBytes(200);

        // CBC tamper
        byte[] iv = randBytes(16);
        byte[] cbc = aes.encryptCbcPkcs7(msg, key, iv);
        cbc[10] ^= 0x01; // flip one bit

        boolean cbcFailed = false;
        byte[] cbcDec = null;
        try {
            cbcDec = aes.decryptCbcPkcs7(cbc, key, iv);
        } catch (Exception e) {
            cbcFailed = true; // often due to padding error if you validate padding
        }

        if (!cbcFailed) {
            // if it didn't throw, it MUST not equal original
            if (Arrays.equals(msg, cbcDec)) {
                throw new AssertionError("CBC tamper unexpectedly produced original plaintext");
            }
        }

        // CTR tamper
        byte[] nc = randBytes(16);
        byte[] ctr = aes.ctrMode(msg, key, nc);
        ctr[10] ^= 0x01;
        byte[] ctrDec = aes.ctrMode(ctr, key, nc);

        if (Arrays.equals(msg, ctrDec)) {
            throw new AssertionError("CTR tamper unexpectedly produced original plaintext");
        }

        System.out.println("OK: Tamper behavior (CBC/CTR) sanity");
    }

    // ------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------
    private static byte[] jceEncrypt(String transformation, byte[] key, byte[] ivOrNc, byte[] msg) throws Exception {
        Cipher c = Cipher.getInstance(transformation);
        SecretKeySpec ks = new SecretKeySpec(key, "AES");

        if (ivOrNc == null) {
            c.init(Cipher.ENCRYPT_MODE, ks);
        } else {
            c.init(Cipher.ENCRYPT_MODE, ks, new IvParameterSpec(ivOrNc));
        }
        return c.doFinal(msg);
    }

    private static void assertEq(String name, byte[] expected, byte[] actual) {
        if (!Arrays.equals(expected, actual)) {
            throw new AssertionError(name + " FAILED\nExpected: " + toHex(expected) + "\nActual:   " + toHex(actual));
        }
    }

    private static byte[] randBytes(int n) {
        byte[] b = new byte[n];
        rnd.nextBytes(b);
        return b;
    }

    private static byte[] hex(String s) {
        int len = s.length();
        if ((len & 1) != 0) throw new IllegalArgumentException("hex length must be even");
        byte[] out = new byte[len / 2];
        for (int i = 0; i < len; i += 2) {
            int hi = Character.digit(s.charAt(i), 16);
            int lo = Character.digit(s.charAt(i + 1), 16);
            if (hi < 0 || lo < 0) throw new IllegalArgumentException("invalid hex");
            out[i / 2] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    private static String toHex(byte[] data) {
        StringBuilder sb = new StringBuilder(data.length * 2);
        for (byte b : data) sb.append(String.format("%02x", b));
        return sb.toString();
    }



    private static void testKnownAnswer_AES192_Block() {
        AESCipher aes = new AESCipher();

        byte[] key = hex("000102030405060708090a0b0c0d0e0f1011121314151617");
        byte[] pt  = hex("00112233445566778899aabbccddeeff");
        byte[] exp = hex("dda97ca4864cdfe06eaf70a0ec0d7191");

        byte[] expanded = new AESKeyScheduler(key).generateKeys();
        byte[] ct = aes.encryptBlock(pt, expanded);
        assertEq("KAT AES-192 encryptBlock", exp, ct);

        byte[] dec = aes.decryptBlock(ct, expanded);
        assertEq("KAT AES-192 decryptBlock", pt, dec);

        System.out.println("OK: Known-answer AES-192 block");
    }

    private static void testKnownAnswer_AES256_Block() {
        AESCipher aes = new AESCipher();

        byte[] key = hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        byte[] pt  = hex("00112233445566778899aabbccddeeff");
        byte[] exp = hex("8ea2b7ca516745bfeafc49904b496089");

        byte[] expanded = new AESKeyScheduler(key).generateKeys();
        byte[] ct = aes.encryptBlock(pt, expanded);
        assertEq("KAT AES-256 encryptBlock", exp, ct);

        byte[] dec = aes.decryptBlock(ct, expanded);
        assertEq("KAT AES-256 decryptBlock", pt, dec);

        System.out.println("OK: Known-answer AES-256 block");
    }

    private static void testInvalidPaddingCases() {
        System.out.println("Running invalid padding tests...");

        // Case A: length not multiple of 16 -> must throw
        assertThrows("Unpad rejects non-multiple-of-16", () ->
                AESUtils.pkcs7Unpad(new byte[15])
        );

        // Case B: last byte = 0 -> invalid
        byte[] bad0 = new byte[16];
        bad0[15] = 0;
        assertThrows("Unpad rejects padding=0", () -> AESUtils.pkcs7Unpad(bad0));

        // Case C: last byte > 16 -> invalid
        byte[] badBig = new byte[16];
        badBig[15] = 17;
        assertThrows("Unpad rejects padding>16", () -> AESUtils.pkcs7Unpad(badBig));

        // Case D: inconsistent padding bytes (e.g., ... 02 03) -> invalid
        byte[] badInconsistent = new byte[16];
        Arrays.fill(badInconsistent, (byte) 0x41);
        badInconsistent[14] = 0x02;
        badInconsistent[15] = 0x03;
        assertThrows("Unpad rejects inconsistent padding", () -> AESUtils.pkcs7Unpad(badInconsistent));

        System.out.println("OK: Invalid padding tests");
    }

    private static void assertThrows(String name, Runnable r) {
        try {
            r.run();
            throw new AssertionError(name + " FAILED (expected exception)");
        } catch (Exception ignored) {
            // pass
        }
    }
    private static void testFileRoundtrip_AllModes() throws Exception {
        System.out.println("Running file roundtrip tests...");

        byte[] key = randBytes(16);

        // random file content
        byte[] original = randBytes(5000);

        java.nio.file.Path in  = java.nio.file.Files.createTempFile("aes_in_", ".bin");
        java.nio.file.Path enc = java.nio.file.Files.createTempFile("aes_enc_", ".bin");
        java.nio.file.Path out = java.nio.file.Files.createTempFile("aes_out_", ".bin");

        java.nio.file.Files.write(in, original);

        // ECB
        AESUtils.encryptFile(in.toString(), enc.toString(), key, AESUtils.AESMode.ECB);
        AESUtils.decryptFile(enc.toString(), out.toString(), key, AESUtils.AESMode.ECB);
        assertEq("File roundtrip ECB", original, java.nio.file.Files.readAllBytes(out));

        // CBC (file contains 16-byte IV header)
        AESUtils.encryptFile(in.toString(), enc.toString(), key, AESUtils.AESMode.CBC);
        byte[] encBytesCbc = java.nio.file.Files.readAllBytes(enc);
        if (encBytesCbc.length < 16) throw new AssertionError("CBC file too short");
        AESUtils.decryptFile(enc.toString(), out.toString(), key, AESUtils.AESMode.CBC);
        assertEq("File roundtrip CBC", original, java.nio.file.Files.readAllBytes(out));

        // CTR (file contains 16-byte nonceCounter header)
        AESUtils.encryptFile(in.toString(), enc.toString(), key, AESUtils.AESMode.CTR);
        byte[] encBytesCtr = java.nio.file.Files.readAllBytes(enc);
        if (encBytesCtr.length < 16) throw new AssertionError("CTR file too short");
        AESUtils.decryptFile(enc.toString(), out.toString(), key, AESUtils.AESMode.CTR);
        assertEq("File roundtrip CTR", original, java.nio.file.Files.readAllBytes(out));

        System.out.println("OK: File roundtrip ECB/CBC/CTR");
    }




}

