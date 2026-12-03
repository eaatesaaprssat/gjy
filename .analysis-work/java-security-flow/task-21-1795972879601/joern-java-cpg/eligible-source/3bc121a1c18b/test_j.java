// MisuseCases.java
// 密码算法误用回归样例（Java）。每个方法对应清单类别，注释含 EXPECT。
// 仅用于 SAST/规则回归，不要用于生产。部分 API 未补全 import 与异常处理以便聚焦误用模式。
import javax.crypto.*;
import javax.crypto.spec.*;
import java.security.*;
import java.security.cert.X509Certificate;
import java.net.*;
import java.nio.file.*;
import java.util.*;
import java.sql.*;
import javax.net.ssl.*;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

public class MisuseCases {

    static byte[] data = "data".getBytes();
    static byte[] key16 = "0123456789abcdef".getBytes();
    static byte[] iv = new byte[16];
    static String token = "jwt";
    static String password = "pwd";
    static String secret = "secret";

    // ================= 1. 国密算法应用测评 =================
    void gm_1_1_to_1_4() throws Exception {
        // EXPECT: 1.1/1.2/1.3 场景声明 SM4，实际 AES/ECB；国密选型错配
        String cfg = "SM4/CBC/PKCS5Padding";
        Cipher c1 = Cipher.getInstance("AES/ECB/PKCS5Padding");
        c1.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key16, "AES"));

        // EXPECT: 1.2 口令场景用 SM3 普通摘要代替专用口令 KDF
        MessageDigest md = MessageDigest.getInstance("SM3");
        md.update(password.getBytes());
        byte[] pwdHash = md.digest();

        // EXPECT: 1.4 Provider/能力缺失后降级为明文
        if (!providerHasSm4()) {
            return data; // 降级明文
        }
    }

    // ================= 2. 密码算法与工作模式测评 =================
    void alg_2_1_to_2_5() throws Exception {
        // EXPECT: 2.1 弱摘要/弱算法
        MessageDigest.getInstance("MD5");
        Cipher.getInstance("DES/ECB/PKCS5Padding");

        // EXPECT: 2.3 不安全工作模式
        Cipher.getInstance("AES/ECB/PKCS5Padding");

        // EXPECT: 2.4 RSA 无填充/弱填充
        Cipher.getInstance("RSA/ECB/NoPadding");

        // EXPECT: 2.2 未 init 就 doFinal；调用顺序错误
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.doFinal(data);

        // EXPECT: 2.2/2.5 先 verify 后 update，签名顺序错误
        Signature s = Signature.getInstance("SHA1withRSA");
        s.verify(new byte[0]);
        s.update(data);
    }

    // ================= 3. 密钥管理测评 =================
    void key_3_1_to_3_5() throws Exception {
        // EXPECT: 3.1/3.3 硬编码密钥、弱密钥长度
        byte[] key = "1234567890123456".getBytes();
        KeyGenerator kg = KeyGenerator.getInstance("AES");
        kg.init(64);

        // EXPECT: 3.1 RSA 512 位弱密钥
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(512);

        // EXPECT: 3.2 用普通 Random 生成密钥材料
        byte[] k = new byte[16];
        new Random().nextBytes(k);

        // EXPECT: 3.4/3.5 停用/旧版本密钥继续使用，无轮换/销毁证据
        KeyStore ks = KeyStore.getInstance("JKS");
        SecretKey old = (SecretKey) ks.getKey("old-key-v1", "pwd".toCharArray());
        Cipher.getInstance("AES/CBC/PKCS5Padding")
                .init(Cipher.ENCRYPT_MODE, old, new IvParameterSpec(iv));
    }

    // ================= 4. 随机值与初始值安全测评 =================
    void rand_4_1_to_4_4() throws Exception {
        // EXPECT: 4.1 普通 Random / 固定种子 SecureRandom
        new Random().nextInt();
        SecureRandom sr = new SecureRandom();
        sr.setSeed(123L);

        // EXPECT: 4.2/4.4 全零固定 IV、固定 GCM nonce 重用
        byte[] zeroIv = new byte[16];
        Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key16, "AES"), new IvParameterSpec(zeroIv));

        byte[] nonce = "fixednonce".getBytes();
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key16, "AES"), new GCMParameterSpec(128, nonce));
    }

    // ================= 5. 数据存储与传输保护测评 =================
    void store_5_1_to_5_5() throws Exception {
        // EXPECT: 5.1 敏感数据明文落库/日志/对象存储
        Connection db = DriverManager.getConnection("jdbc:h2:mem:");
        db.createStatement().execute("insert into t(secret) values('" + secret + "')");
        java.util.logging.Logger.getGlobal().info("secret=" + secret);

        // EXPECT: 5.2 HTTP 明文传输
        HttpURLConnection conn = (HttpURLConnection) new URL("http://api/x").openConnection();
        conn.getOutputStream().write(secret.getBytes());

        // EXPECT: 5.3 Redis/导出明文
        Files.write(Paths.get("export.csv"), secret.getBytes());

        // EXPECT: 5.4 只用 MD5 做“完整性”
        String sum = toHex(MessageDigest.getInstance("MD5").digest(secret.getBytes()));

        // EXPECT: 5.5 落库加密，导出明文，保护不一致
        encryptToDb(secret);
        exportCsvPlain(secret);
    }

    // ================= 6. 身份鉴别与访问控制测评 =================
    void auth_6_1_to_6_4() throws Exception {
        // EXPECT: 6.1/6.2 JWT 未验签 / none 算法
        // JJWT: Jwts.parser().parseClaimsJwt(token);

        // EXPECT: 6.1/6.2 验证返回值未控制成功分支
        Signature sig = Signature.getInstance("SHA256withRSA");
        boolean ok = sig.verify(new byte[0]);
        // ok 被忽略，继续建会话
        Object session = new Object();
        ((Map<String, Object>) session).put("user", "user");

        // EXPECT: 6.2 明文口令比较
        if (password.equals(loadStoredPassword())) login();

        // EXPECT: 6.3 通配角色/空允许角色
        String[] allowedRoles = new String[]{"*"};

        // EXPECT: 6.4 敏感操作前没有授权检查
        KeyStore.getInstance("JKS").getKey("secretKey", "pwd".toCharArray());
    }

    // ================= 7. 密码协议、证书及密码组件应用测评 =================
    void proto_7_1_to_7_5() throws Exception {
        // EXPECT: 7.1/7.2 弱 TLS 版本
        SSLContext.getInstance("TLSv1");

        // EXPECT: 7.1/7.3 Trust-All / 关闭主机名校验
        HttpsURLConnection.setDefaultHostnameVerifier((h, s) -> true);
        TrustManager[] trustAll = new TrustManager[]{new X509TrustManager() {
            public void checkClientTrusted(X509Certificate[] c, String a) {}
            public void checkServerTrusted(X509Certificate[] c, String a) {}
            public X509Certificate[] getAcceptedIssuers() { return null; }
        }};

        // EXPECT: 7.4 国密组件调用模式错误/顺序错误
        Cipher c = Cipher.getInstance("SM4/ECB/PKCS5Padding", "BC");
        c.doFinal(data); // 未 init

        // EXPECT: 7.5 Provider/证书/配置不一致：配置 SM2，证书却是 RSA
        X509Certificate cert = loadRsaCert();
    }

    // ================= 8. 扩展检测能力 =================
    void ext_1_4_5() throws Exception {
        // EXPECT: 扩1/扩5 字段硬编码密钥/IV
        CryptoHolder h = new CryptoHolder();
        h.key = "0123456789abcdef".getBytes();
        h.iv = new byte[16];

        // EXPECT: 扩4 跨函数调用顺序错误：encrypt 前没有 setKey/init
        ext_1_4_5_a(h);
    }

    void ext_1_4_5_a(CryptoHolder h) throws Exception { ext_1_4_5_b(h); }
    void ext_1_4_5_b(CryptoHolder h) throws Exception {
        Cipher c = Cipher.getInstance("SM4/ECB/PKCS5Padding", "BC");
        c.doFinal(data);
    }

    void ext_2_3() throws Exception {
        // EXPECT: 扩2/扩3 import BouncyCastle，但实际走 JCA MD5
        Security.addProvider(new BouncyCastleProvider());
        MessageDigest.getInstance("MD5");
    }

    void ext_9_12() throws Exception {
        // EXPECT: 扩9 JWT none/未验签
        // Jwts.parser().parseClaimsJwt(token);

        // EXPECT: 扩10 先建会话后认证
        Object session = new Object();
        ((Map<String, Object>) session).put("user", "user");
        verifyPassword(password);

        // EXPECT: 扩11 弱 TLS / Trust-All
        SSLContext.getInstance("TLSv1");
        HttpsURLConnection.setDefaultHostnameVerifier((h, s) -> true);

        // EXPECT: 扩12 明文 FTP/Telnet
        // FTPClient ftp = new FTPClient(); ftp.connect("ftp.example.com");
        // TelnetClient telnet = new TelnetClient(); telnet.connect("host", 23);
    }

    void ext_13() throws Exception {
        // EXPECT: 扩13 JJWT 未验签/none
        // Jwts.parser().parseClaimsJwt(token);

        // EXPECT: 扩13 TLS Trust-All / 主机名绕过
        HttpsURLConnection.setDefaultHostnameVerifier((h, s) -> true);

        // EXPECT: 扩13 Commons Net 明文 FTP/Telnet
        // FTPClient ftp = new FTPClient(); ftp.connect("ftp.example.com");
        // TelnetClient telnet = new TelnetClient(); telnet.connect("host", 23);
    }

    // ---- 占位辅助，保证样例可读 ----
    static boolean providerHasSm4() { return false; }
    static void store(byte[] b) {}
    static String toHex(byte[] b) { return ""; }
    static void encryptToDb(String s) {}
    static void exportCsvPlain(String s) {}
    static String loadStoredPassword() { return ""; }
    static void login() {}
    static X509Certificate loadRsaCert() { return null; }
    static void verifyPassword(String p) {}
    static class CryptoHolder { byte[] key; byte[] iv; }
}