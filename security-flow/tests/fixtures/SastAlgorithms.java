import java.security.MessageDigest;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
public class SastAlgorithms {
    public static void main(String[] args) throws Exception {
        System.out.println(MessageDigest.getInstance("MD5").digest("secret".getBytes()).length);
        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(new byte[16], "AES"));
        System.out.println(cipher.doFinal("secret".getBytes()).length);
    }
}
