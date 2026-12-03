package com.cryptoanalyzer.analyzer.support;

import com.cryptoanalyzer.analyzer.model.CryptoAlgorithm;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * 按语言登记加密算法的真实调用方式。
 * <p>
 * 判定使用了某算法，必须同时满足：
 * 1. 引入了该语言对应的加密库（import / #include / from import，或源码中出现全限定名）
 * 2. 以该库的 API 形态调用了算法（例如 {@code Cipher.getInstance("DES")}、{@code DES.new()}）
 * </p>
 * 禁止仅凭源码中出现 {@code des} 等字母子串就认定算法。
 */
public final class LanguageCryptoApiCatalog {

    private static final List<CryptoApiSignature> SIGNATURES = new ArrayList<>();

    static {
        registerJava();
        registerPython();
        registerCpp();
    }

    private LanguageCryptoApiCatalog() {
    }

    public static List<CryptoApiSignature> all() {
        return List.copyOf(SIGNATURES);
    }

    public static List<CryptoApiSignature> forLanguage(String language) {
        String lang = normalizeLanguage(language);
        return SIGNATURES.stream().filter(s -> s.language().equals(lang)).toList();
    }

    public static List<CryptoApiSignature> forLanguageAndFamily(String language, String family) {
        String lang = normalizeLanguage(language);
        String fam = normalizeFamily(family);
        if (fam == null) {
            return List.of();
        }
        return SIGNATURES.stream()
                .filter(s -> s.language().equals(lang) && s.family().equals(fam))
                .toList();
    }

    public static boolean supports(String language, String family) {
        return !forLanguageAndFamily(language, family).isEmpty();
    }

    public static String normalizeLanguage(String language) {
        if (language == null) {
            return "other";
        }
        return switch (language.toLowerCase(Locale.ROOT)) {
            case "java" -> "java";
            case "python", "py" -> "python";
            case "cpp", "c", "c++", "cc", "cxx", "h", "hpp" -> "cpp";
            default -> language.toLowerCase(Locale.ROOT);
        };
    }

    /**
     * 将规则中的 algorithmId / family / matchKey 归一到目录中的族名。
     */
    public static String normalizeFamily(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        String key = raw.trim().toUpperCase(Locale.ROOT)
                .replace('_', '-')
                .replace(" ", "");
        if (key.startsWith("3DES") || key.startsWith("DESEDE") || key.startsWith("TDES")
                || key.startsWith("TDEA") || key.startsWith("TRIPLEDES")) {
            return "DES3";
        }
        if (key.equals("DES") || key.startsWith("DES/") || key.startsWith("DES-")) {
            return "DES";
        }
        if (key.startsWith("AES")) {
            return "AES";
        }
        if (key.startsWith("MD5")) {
            return "MD5";
        }
        if (key.startsWith("SHA-1") || key.startsWith("SHA1")) {
            return "SHA1";
        }
        if (key.startsWith("SHA-256") || key.startsWith("SHA256")
                || key.startsWith("SHA-384") || key.startsWith("SHA384")
                || key.startsWith("SHA-512") || key.startsWith("SHA512")
                || key.startsWith("SHA2") || key.startsWith("SHA3")) {
            return "SHA256";
        }
        if (key.startsWith("RSA")) {
            return "RSA";
        }
        if (key.startsWith("SM2")) {
            return "SM2";
        }
        if (key.startsWith("SM3") || key.startsWith("HMAC-SM3")) {
            return "SM3";
        }
        if (key.startsWith("SM4") || key.startsWith("SMS4")) {
            return "SM4";
        }
        if (key.startsWith("JWT") || key.contains("JSONWEBTOKEN")) {
            return "JWT";
        }
        if (key.startsWith("BCRYPT")) {
            return "BCRYPT";
        }
        if (key.startsWith("SCRYPT")) {
            return "SCRYPT";
        }
        if (key.startsWith("PBKDF2") || key.startsWith("ARGON2")) {
            return "PBKDF2";
        }
        if (key.startsWith("HMAC") || key.startsWith("HKDF")) {
            return "HMAC";
        }
        if (key.startsWith("RC4") || key.startsWith("ARCFOUR") || key.startsWith("ARC4")) {
            return "RC4";
        }
        return key;
    }

    private static void registerJava() {
        String[] jca = {"javax.crypto", "java.security", "com.sun.crypto"};
        String[] hutool = {"cn.hutool.crypto"};
        String[] bc = {"org.bouncycastle"};
        String[] springCrypto = {"org.springframework.security.crypto"};
        String[] jcaAndBc = join(jca, bc, hutool);

        add("java", CryptoAlgorithm.DES, "DES", jcaAndBc,
                "Cipher\\.getInstance\\s*\\(\\s*[\"']DES(?:/[^\"']*)?[\"']"
                        + "|new\\s+DESKeySpec\\b"
                        + "|SecretKeyFactory\\.getInstance\\s*\\(\\s*[\"']DES[\"']"
                        + "|SecretKeySpec\\s*\\([^;]{0,160}[\"']DES[\"']"
                        + "|\\bDESEngine\\b",
                "Cipher.getInstance(\"DES\")");
        add("java", CryptoAlgorithm.DES, "DES", hutool,
                "SecureUtil\\.des\\s*\\(|\\bDesUtil\\b"
                        + "|new\\s+(?:cn\\.hutool\\.crypto\\.symmetric\\.)?DES\\s*\\(",
                "SecureUtil.des / Hutool DES");
        add("java", CryptoAlgorithm.DES3, "DES3", jcaAndBc,
                "Cipher\\.getInstance\\s*\\(\\s*[\"']DESede(?:/[^\"']*)?[\"']"
                        + "|new\\s+DESedeKeySpec\\b"
                        + "|SecretKeyFactory\\.getInstance\\s*\\(\\s*[\"']DESede[\"']"
                        + "|SecretKeySpec\\s*\\([^;]{0,160}[\"']DESede[\"']"
                        + "|SecureUtil\\.desede\\s*\\("
                        + "|\\bTripleDES\\b|\\bDESedeEngine\\b",
                "Cipher.getInstance(\"DESede\")");
        add("java", CryptoAlgorithm.AES, "AES", jcaAndBc,
                "Cipher\\.getInstance\\s*\\(\\s*[\"']AES(?:/[^\"']*)?[\"']"
                        + "|KeyGenerator\\.getInstance\\s*\\(\\s*[\"']AES[\"']"
                        + "|SecretKeySpec\\s*\\([^;]{0,160}[\"']AES[\"']"
                        + "|new\\s+GCMParameterSpec\\b"
                        + "|SecureUtil\\.aes\\s*\\("
                        + "|\\bAESEngine\\b|\\bAESUtil\\b",
                "Cipher.getInstance(\"AES\")");
        add("java", CryptoAlgorithm.MD5, "MD5", join(jca, hutool, new String[]{
                        "org.apache.commons.codec", "org.springframework.util"}),
                "MessageDigest\\.getInstance\\s*\\(\\s*[\"']MD5[\"']"
                        + "|DigestUtils\\.md5"
                        + "|DigestUtil\\.md5"
                        + "|\\bMd5Hash\\b"
                        + "|Hashing\\.md5\\s*\\(",
                "MessageDigest.getInstance(\"MD5\")");
        add("java", CryptoAlgorithm.SHA1, "SHA1", join(jca, hutool, new String[]{"org.apache.commons.codec"}),
                "MessageDigest\\.getInstance\\s*\\(\\s*[\"']SHA-?1[\"']"
                        + "|DigestUtils\\.sha1"
                        + "|DigestUtil\\.sha1",
                "MessageDigest.getInstance(\"SHA-1\")");
        add("java", CryptoAlgorithm.SHA256, "SHA256", join(jca, hutool, new String[]{"org.apache.commons.codec"}),
                "MessageDigest\\.getInstance\\s*\\(\\s*[\"']SHA(?:-?(?:256|384|512)|3-?(?:256|384|512))[\"']"
                        + "|DigestUtils\\.sha(?:256|384|512)"
                        + "|DigestUtil\\.sha(?:256|384|512)",
                "MessageDigest.getInstance(\"SHA-256\")");
        add("java", CryptoAlgorithm.RSA, "RSA", jcaAndBc,
                "KeyPairGenerator\\.getInstance\\s*\\(\\s*[\"']RSA[\"']"
                        + "|Cipher\\.getInstance\\s*\\(\\s*[\"']RSA(?:/[^\"']*)?[\"']"
                        + "|Signature\\.getInstance\\s*\\(\\s*[\"'][^\"']*RSA[^\"']*[\"']"
                        + "|KeyFactory\\.getInstance\\s*\\(\\s*[\"']RSA[\"']"
                        + "|\\bRSAPublicKey\\b|\\bRSAPrivateKey\\b"
                        + "|SecureUtil\\.rsa\\s*\\(",
                "KeyPairGenerator.getInstance(\"RSA\")");
        add("java", CryptoAlgorithm.SM4, "SM4", join(hutool, bc, jca),
                "SmUtil\\.sm4|\\bSM4Engine\\b|\\bSM4Util\\b"
                        + "|Cipher\\.getInstance\\s*\\(\\s*[\"']SM4(?:/[^\"']*)?[\"']",
                "SmUtil.sm4 / Cipher.getInstance(\"SM4\")");
        add("java", CryptoAlgorithm.SM2, "SM2", join(hutool, bc),
                "SmUtil\\.sm2|\\bSM2Engine\\b|\\bSM2Util\\b",
                "SmUtil.sm2");
        add("java", CryptoAlgorithm.SM3, "SM3", join(hutool, bc),
                "SmUtil\\.sm3|\\bSM3Digest\\b|\\bSM3Util\\b"
                        + "|MessageDigest\\.getInstance\\s*\\(\\s*[\"']SM3[\"']",
                "SmUtil.sm3");
        add("java", CryptoAlgorithm.BCrypt, "BCRYPT",
                join(springCrypto, new String[]{"org.mindrot.jbcrypt", "at.favre.lib.crypto.bcrypt"}),
                "BCryptPasswordEncoder|passwordEncoder\\.encode|passwordEncoder\\.matches"
                        + "|BCrypt\\.hashpw|BCrypt\\.gensalt|BCrypt\\.checkpw",
                "BCryptPasswordEncoder");
        add("java", CryptoAlgorithm.SCrypt, "SCRYPT", springCrypto,
                "SCryptPasswordEncoder|\\bSCrypt\\.generate",
                "SCryptPasswordEncoder");
        add("java", CryptoAlgorithm.PBKDF2, "PBKDF2", join(jca, springCrypto),
                "Pbkdf2PasswordEncoder|PBKDF2WithHmac|SecretKeyFactory\\.getInstance\\s*\\(\\s*[\"']PBKDF2",
                "Pbkdf2PasswordEncoder");
        add("java", CryptoAlgorithm.JWT, "JWT",
                new String[]{"io.jsonwebtoken", "com.auth0.jwt", "cn.hutool.jwt", "org.springframework.security.oauth2"},
                "Jwts\\.(?:builder|parser|parserBuilder)|JWT\\.create\\s*\\(|Algorithm\\.(HMAC|RSA)|JwtUtil\\.",
                "Jwts.builder / JWT.create");
        add("java", CryptoAlgorithm.HMAC, "HMAC", jca,
                "Mac\\.getInstance\\s*\\(\\s*[\"']Hmac",
                "Mac.getInstance(\"Hmac...\")");
        add("java", CryptoAlgorithm.RC4, "RC4", jcaAndBc,
                "Cipher\\.getInstance\\s*\\(\\s*[\"'](?:RC4|ARCFOUR)(?:/[^\"']*)?[\"']",
                "Cipher.getInstance(\"RC4\")");
    }

    private static void registerPython() {
        String[] pycrypto = {"Crypto.Cipher", "Cryptodome.Cipher", "Crypto", "Cryptodome"};
        String[] cryptography = {"cryptography"};
        String[] hashlib = {"hashlib"};

        add("python", CryptoAlgorithm.DES, "DES", join(pycrypto, cryptography, new String[]{"pyDes"}),
                "\\bDES\\.new\\s*\\(|algorithms\\.DES\\b|\\bpyDes\\.|des\\.encrypt\\s*\\(",
                "DES.new() / algorithms.DES");
        add("python", CryptoAlgorithm.DES3, "DES3", join(pycrypto, cryptography),
                "\\bDES3\\.new\\s*\\(|algorithms\\.TripleDES\\b|algorithms\\.DES3\\b",
                "DES3.new() / algorithms.TripleDES");
        add("python", CryptoAlgorithm.AES, "AES", join(pycrypto, cryptography, new String[]{"cryptography.fernet"}),
                "\\bAES\\.new\\s*\\(|algorithms\\.AES\\b|\\bFernet\\s*\\(|AESGCM\\s*\\(|modes\\.GCM\\b",
                "AES.new() / Fernet");
        add("python", CryptoAlgorithm.MD5, "MD5", join(hashlib, pycrypto, new String[]{"Crypto.Hash"}),
                "hashlib\\.md5\\s*\\(|hashlib\\.new\\s*\\(\\s*[\"']md5[\"']|\\bMD5\\.new\\s*\\(|\\bmd5\\s*\\(",
                "hashlib.md5()");
        add("python", CryptoAlgorithm.SHA1, "SHA1", hashlib,
                "hashlib\\.sha1\\s*\\(|hashlib\\.new\\s*\\(\\s*[\"']sha1[\"']",
                "hashlib.sha1()");
        add("python", CryptoAlgorithm.SHA256, "SHA256", hashlib,
                "hashlib\\.sha(?:224|256|384|512)\\s*\\(|hashlib\\.new\\s*\\(\\s*[\"']sha(?:224|256|384|512)[\"']",
                "hashlib.sha256()");
        add("python", CryptoAlgorithm.RSA, "RSA",
                join(pycrypto, cryptography, new String[]{"Crypto.PublicKey", "Crypto.Cipher"}),
                "RSA\\.generate\\s*\\(|RSA\\.import_key\\s*\\(|PKCS1_OAEP|serialization\\.load_pem_private_key"
                        + "|hashes\\.SHA256\\s*\\([^)]*rsa|rsa\\.generate_private_key",
                "RSA.generate / PKCS1_OAEP");
        add("python", CryptoAlgorithm.SM4, "SM4", new String[]{"gmssl", "gmssl.sm4", "pysmx"},
                "\\bCryptSM4\\b|sm4\\.CryptSM4|SM4_ENCRYPT|sm4_encrypt",
                "gmssl SM4");
        add("python", CryptoAlgorithm.SM2, "SM2", new String[]{"gmssl", "gmssl.sm2"},
                "\\bCryptSM2\\b|sm2\\.CryptSM2",
                "gmssl SM2");
        add("python", CryptoAlgorithm.SM3, "SM3", new String[]{"gmssl", "gmssl.sm3"},
                "sm3_hash\\s*\\(|sm3\\.sm3_hash",
                "gmssl sm3_hash");
        add("python", CryptoAlgorithm.BCrypt, "BCRYPT",
                new String[]{"bcrypt", "passlib", "django.contrib.auth", "werkzeug.security"},
                "bcrypt\\.hashpw|bcrypt\\.checkpw|bcrypt\\.gensalt"
                        + "|make_password\\s*\\(|check_password\\s*\\("
                        + "|generate_password_hash\\s*\\(|check_password_hash\\s*\\(",
                "bcrypt.hashpw / make_password");
        add("python", CryptoAlgorithm.PBKDF2, "PBKDF2", join(hashlib, cryptography, new String[]{"passlib"}),
                "pbkdf2_hmac\\s*\\(|PBKDF2HMAC\\s*\\(|pbkdf2_sha",
                "hashlib.pbkdf2_hmac");
        add("python", CryptoAlgorithm.JWT, "JWT", new String[]{"jwt", "PyJWT", "jose", "flask_jwt"},
                "jwt\\.encode\\s*\\(|jwt\\.decode\\s*\\(|jwt\\.ExpiredSignatureError|jose\\.jwt",
                "jwt.encode / jwt.decode");
        add("python", CryptoAlgorithm.HMAC, "HMAC", new String[]{"hmac", "hashlib"},
                "hmac\\.new\\s*\\(|hmac\\.digest\\s*\\(|hmac\\.compare_digest",
                "hmac.new()");
        add("python", CryptoAlgorithm.RC4, "RC4", pycrypto,
                "\\bARC4\\.new\\s*\\(|algorithms\\.ARC4\\b",
                "ARC4.new()");
    }

    private static void registerCpp() {
        String[] openssl = {"openssl/", "openssl/evp.h", "openssl/ssl.h"};

        add("cpp", CryptoAlgorithm.DES, "DES",
                join(openssl, new String[]{"openssl/des.h", "des.h"}),
                "\\bDES_set_key(?:_unchecked|_checked)?\\s*\\(|\\bDES_ecb_encrypt\\s*\\("
                        + "|\\bDES_ncbc_encrypt\\s*\\(|\\bDES_cbc_encrypt\\s*\\("
                        + "|\\bDES_encrypt[123]?\\s*\\(|\\bEVP_des_(?:cbc|ecb|cfb|ofb|ede3)",
                "DES_set_key / EVP_des_*");
        add("cpp", CryptoAlgorithm.DES3, "DES3",
                join(openssl, new String[]{"openssl/des.h"}),
                "\\bDES_ede3_|\\bEVP_des_ede3",
                "EVP_des_ede3");
        add("cpp", CryptoAlgorithm.AES, "AES",
                join(openssl, new String[]{"openssl/aes.h", "aes.h"}),
                "\\bAES_encrypt\\s*\\(|\\bAES_decrypt\\s*\\(|\\bAES_set_encrypt_key\\s*\\("
                        + "|\\bAES_cbc_encrypt\\s*\\(|\\bEVP_aes_",
                "AES_encrypt / EVP_aes_*");
        add("cpp", CryptoAlgorithm.MD5, "MD5",
                join(openssl, new String[]{"openssl/md5.h", "md5.h", "CommonCrypto/CommonDigest.h"}),
                "\\bMD5_Init\\s*\\(|\\bMD5_Update\\s*\\(|\\bMD5_Final\\s*\\("
                        + "|\\bMD5\\s*\\(|\\bEVP_md5\\s*\\(|\\bCC_MD5\\s*\\(",
                "MD5() / MD5_Init / EVP_md5");
        add("cpp", CryptoAlgorithm.SHA1, "SHA1",
                join(openssl, new String[]{"openssl/sha.h"}),
                "\\bSHA1_Init\\s*\\(|\\bSHA1_Update\\s*\\(|\\bSHA1_Final\\s*\\("
                        + "|\\bSHA1\\s*\\(|\\bEVP_sha1\\s*\\(",
                "SHA1() / EVP_sha1");
        add("cpp", CryptoAlgorithm.SHA256, "SHA256",
                join(openssl, new String[]{"openssl/sha.h"}),
                "\\bSHA(?:224|256|384|512)_Init\\s*\\(|\\bSHA(?:224|256|384|512)\\s*\\("
                        + "|\\bEVP_sha(?:224|256|384|512)\\s*\\(",
                "SHA256() / EVP_sha256");
        add("cpp", CryptoAlgorithm.RSA, "RSA",
                join(openssl, new String[]{"openssl/rsa.h", "rsa.h"}),
                "\\bRSA_generate_key(?:_ex)?\\s*\\(|\\bRSA_public_encrypt\\s*\\("
                        + "|\\bRSA_private_decrypt\\s*\\(|\\bEVP_PKEY_RSA\\b|\\bRSA_new\\s*\\(",
                "RSA_generate_key / RSA_public_encrypt");
        add("cpp", CryptoAlgorithm.SM4, "SM4",
                join(openssl, new String[]{"openssl/evp.h", "gmssl"}),
                "\\bSM4_setkey|\\bsm4_encrypt|\\bEVP_sm4",
                "SM4_setkey / EVP_sm4");
        add("cpp", CryptoAlgorithm.SM2, "SM2",
                join(openssl, new String[]{"gmssl"}),
                "\\bSM2_|\\bEVP_PKEY_SM2",
                "SM2_* / EVP_PKEY_SM2");
        add("cpp", CryptoAlgorithm.SM3, "SM3",
                join(openssl, new String[]{"gmssl"}),
                "\\bSM3_Init|\\bsm3_digest|\\bEVP_sm3",
                "SM3_Init / EVP_sm3");
        add("cpp", CryptoAlgorithm.BCrypt, "BCRYPT",
                new String[]{"bcrypt.h", "windows.h", "ntstatus.h"},
                "BCryptOpenAlgorithmProvider|BCryptHashPassword|\\bbcrypt_hashpw",
                "BCryptHashPassword");
        add("cpp", CryptoAlgorithm.JWT, "JWT",
                new String[]{"jwt.h", "jwt-cpp", "libjwt"},
                "\\bjwt_encode\\s*\\(|\\bjwt_decode\\s*\\(|jwt::create|jwt::decode",
                "jwt_encode / jwt::create");
        add("cpp", CryptoAlgorithm.HMAC, "HMAC", openssl,
                "\\bHMAC\\s*\\(|\\bHMAC_Init|\\bEVP_PKEY_HMAC",
                "HMAC()");
        add("cpp", CryptoAlgorithm.RC4, "RC4",
                join(openssl, new String[]{"openssl/rc4.h"}),
                "\\bRC4_set_key\\s*\\(|\\bEVP_rc4",
                "RC4_set_key / EVP_rc4");
    }

    private static void add(String language, CryptoAlgorithm algorithm, String family,
                            String[] importHints, String apiRegex, String apiName) {
        SIGNATURES.add(new CryptoApiSignature(
                language,
                algorithm,
                family,
                List.of(importHints),
                Pattern.compile("(?i)(?:" + apiRegex + ")"),
                apiName
        ));
    }

    private static String[] join(String[]... arrays) {
        List<String> all = new ArrayList<>();
        for (String[] array : arrays) {
            all.addAll(List.of(array));
        }
        return all.toArray(String[]::new);
    }
}
