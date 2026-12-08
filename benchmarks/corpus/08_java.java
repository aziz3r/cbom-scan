import java.security.*;
import javax.crypto.Cipher;
import javax.crypto.Mac;

class Corpus {
    static final String DIGEST = "MD5";

    void run() throws Exception {
        MessageDigest.getInstance(DIGEST); // expect: MD5
        MessageDigest.getInstance("SHA-256"); // expect: SHA-256
        Cipher.getInstance("AES/GCM/NoPadding"); // expect: AES
        Cipher.getInstance("DESede/CBC/PKCS5Padding"); // expect: 3DES
        Mac.getInstance("HmacSHA512"); // expect: HMAC-SHA-512
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA"); // expect: RSA
        generator.initialize(3072);
        Signature.getInstance("SHA384withECDSA"); // expect: SHA-384, ECDSA
        // MessageDigest.getInstance("MD5") dans un commentaire
        String help = "Cipher.getInstance(\"DES\")";
    }
}
