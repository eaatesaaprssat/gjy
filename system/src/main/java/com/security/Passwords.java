package com.security;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

public final class Passwords {
    private Passwords() {}
    public static final String REQUIREMENT = "密码须为 10 至 128 位，包含英文大写字母、小写字母、数字和特殊符号";
    public static void validateUserStrength(String password) {
        if (password == null || password.length() <= 8 || password.length() > 128)
            throw new IllegalArgumentException("密码长度须大于 8 位，最多 128 位");
    }
    public static void validateStrength(String password) {
        if (password == null || password.length() < 10 || password.length() > 128
                || !password.matches("(?s).*[A-Z].*") || !password.matches("(?s).*[a-z].*")
                || !password.matches("(?s).*[0-9].*") || !password.matches("(?s).*[\\p{Punct}].*")) {
            throw new IllegalArgumentException(REQUIREMENT);
        }
    }
    public static String version(String stored) {
        try { return Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest(stored.getBytes(java.nio.charset.StandardCharsets.UTF_8))); }
        catch (Exception e) { throw new IllegalStateException("账户校验失败", e); }
    }
    private static byte[] derive(String password, byte[] salt, int iterations) throws Exception {
        var spec = new PBEKeySpec(password.toCharArray(), salt, iterations, 256);
        try { return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded(); }
        finally { spec.clearPassword(); }
    }
    public static String hash(String password) {
        try {
            byte[] salt = new byte[16];
            new SecureRandom().nextBytes(salt);
            var codec = Base64.getUrlEncoder().withoutPadding();
            return "pbkdf2$600000$" + codec.encodeToString(salt) + "$" + codec.encodeToString(derive(password, salt, 600000));
        } catch (Exception e) { throw new IllegalStateException("密码处理失败", e); }
    }
    public static boolean matches(String password, String stored) {
        if (password == null || stored == null) return false;
        try {
            String[] parts = stored.split("[$]");
            if (parts.length != 4 || !parts[0].equals("pbkdf2")) return false;
            int iterations = Integer.parseInt(parts[1]);
            if (iterations < 100000 || iterations > 1000000) return false;
            var codec = Base64.getUrlDecoder();
            return MessageDigest.isEqual(codec.decode(parts[3]), derive(password, codec.decode(parts[2]), iterations));
        } catch (Exception e) { return false; }
    }
}
