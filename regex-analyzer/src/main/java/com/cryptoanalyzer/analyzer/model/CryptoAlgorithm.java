package com.cryptoanalyzer.analyzer.model;

/**
 * 加密算法类型枚举。
 */
public enum CryptoAlgorithm {

    MD5("MD5", false, "已过时，存在碰撞风险，不应用于密码存储"),
    SHA1("SHA-1", false, "已过时，存在碰撞风险"),
    SHA256("SHA-256", true, "可用于哈希，但不应用于密码存储（应使用 BCrypt）"),
    DES("DES", false, "密钥长度过短，已被破解"),
    DES3("3DES", false, "性能差且安全性不足，建议迁移至 AES"),
    AES("AES", true, "需使用 GCM 等认证模式，避免 ECB"),
    RSA("RSA", true, "需使用 OAEP 填充，密钥长度 ≥ 2048"),
    BCrypt("BCrypt", true, "推荐的密码哈希算法"),
    SCrypt("SCrypt", true, "推荐的密码哈希算法"),
    PBKDF2("PBKDF2", true, "可接受，需足够迭代次数"),
    SM2("SM2", true, "国密非对称算法"),
    SM3("SM3", true, "国密哈希算法"),
    SM4("SM4", true, "国密对称加密算法，需正确模式"),
    JWT("JWT", true, "需使用强签名算法，避免 none/弱密钥"),
    HMAC("HMAC", true, "需使用足够长的密钥"),
    RC4("RC4", false, "已被彻底破解，禁止使用"),
    UNKNOWN("未知", false, "未能识别的算法");

    private final String displayName;
    private final boolean recommended;
    private final String note;

    CryptoAlgorithm(String displayName, boolean recommended, String note) {
        this.displayName = displayName;
        this.recommended = recommended;
        this.note = note;
    }

    public String getDisplayName() {
        return displayName;
    }

    public boolean isRecommended() {
        return recommended;
    }

    public String getNote() {
        return note;
    }
}
