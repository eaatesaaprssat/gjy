import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
public class Probe {
 public static byte[] encrypt(byte[] data) throws Exception {
  Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
  cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(new byte[16], "AES"));
  return cipher.doFinal(data);
 }
}
