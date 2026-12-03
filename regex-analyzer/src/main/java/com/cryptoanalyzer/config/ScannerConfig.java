package com.cryptoanalyzer.config;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * 密码/加密相关代码扫描器的核心配置类
 * <p>
 * 采用「建造者模式」设计，支持灵活配置扫描规则，同时预置了针对JeecgBoot、RuoYi等主流Java业务系统的默认配置
 * 核心职责包括：
 * 1. 管理扫描排除目录（如构建产物、依赖目录、日志目录等）
 * 2. 管理需要扫描的文件扩展名（如Java源码、配置文件等）
 * 3. 管理密码/加密相关关键字（用于文本匹配）
 * 4. 管理加密相关的Java导入包/类模式（用于精准识别加密场景）
 * 5. 管理密码相关注解关键字（用于识别注解标记的敏感字段）
 * 6. 管理配置文件中密码相关的键名模式（用于识别配置文件中的敏感配置）
 * 7. 提供扫描行为控制（如是否启用AST扫描、是否扫描配置文件、文件大小限制等）
 * 8. 提供关键字匹配正则的懒加载构建（线程安全）
 * </p>
 *
 * @author guojy
 * @version 1.0
 */
public class ScannerConfig {

    // 默认的成员变量,列表内容可进行拓展

    /**
     * 默认排除的目录名集合 - 这些目录通常包含非源码/非配置文件，无需扫描
     * 包含类型：
     * - 版本控制目录（.git/.svn）
     * - 开发工具配置目录（.idea/.vscode/.settings）
     * - 构建产物目录（target/build/out/dist）
     * - 依赖目录（node_modules）
     * - 构建工具目录（.gradle/.mvn）
     * - 日志目录（logs/log）
     */
    private static final List<String> DEFAULT_EXCLUDED_DIRS = List.of(
            ".git", ".svn", ".idea", ".vscode", ".settings",
            "node_modules", "target", "build", "out", "dist",
            ".gradle", ".mvn", "logs", "log",
            "cmake-build-debug", "cmake-build-release", "x64", "Debug", "Release", ".vs",
            "__pycache__", ".venv", "venv", ".pytest_cache", ".tox", ".mypy_cache"
    );

    /**
     * 默认扫描的文件扩展名集合 - 聚焦Java项目核心的源码和配置文件
     * 包含类型：
     * - Java源码文件（java）
     * - 配置文件（xml/yml/yaml/properties）
     */
    private static final List<String> DEFAULT_INCLUDED_EXTENSIONS = List.of(
            "java", "cpp", "cc", "cxx", "h", "hpp", "hxx", "py",
            "xml", "yml", "yaml", "properties"
    );

    /**
     * 密码/凭证相关关键字集合（不区分大小写匹配）
     * 关键字分类：
     * 1. 密码基础关键字（password/passwd/pwd等）
     * 2. 凭证/密钥关键字（secret/credential/privatekey/accesskey等）
     * 3. 令牌/随机数关键字（token/salt/nonce等）
     * 4. 加解密操作关键字（encrypt/decrypt/cipher等）
     * 5. 哈希/签名关键字（hash/digest/sign/verify 等）
     * 6. 加密框架/工具类关键字（PasswordEncoder/BCryptPasswordEncoder/Cipher 等）
     * 7. 认证授权关键字（login/authenticate/authorization 等）
     * <p>算法名（DES/AES/MD5 等）不放在此列表：算法识别走各语言的 import + API 调用签名，
     * 避免 {@code description} 中的 des 子串被误判为 DES 算法。</p>
     */
    private static final List<String> DEFAULT_PASSWORD_KEYWORDS = List.of(
            "password", "passwd", "pwd", "passphrase",
            "secret", "credential", "credentials",
            "privatekey", "private_key", "privateKey",
            "accesskey", "access_key", "accessKey",
            "secretkey", "secret_key", "secretKey",
            "apikey", "api_key", "apiKey",
            "token", "salt", "nonce", "cipher",
            "encrypt", "decrypt", "encryption", "decryption",
            "hash", "digest", "sign", "verify",
            "bcrypt", "scrypt", "argon2", "pbkdf2",
            "base64", "encode", "decode",
            "PasswordEncoder", "BCryptPasswordEncoder",
            "MessageDigest", "Cipher", "SecretKey",
            "KeyGenerator", "KeyStore", "SecureRandom",
            "login", "authenticate", "authorization"
    );

    /**
     * 加密相关Java类/包的导入路径模式集合
     * 覆盖主流加密框架/工具：
     * - Spring Security加密模块
     * - JDK原生加密包（javax.crypto/java.security）
     * - Shiro加密模块
     * - Hutool工具类加密模块
     * - Druid配置加密模块
     * - Jasypt加密框架
     * - BouncyCastle加密库
     */
    private static final List<String> DEFAULT_CRYPTO_IMPORTS = List.of(
            "org.springframework.security.crypto",
            "javax.crypto", "java.security",
            "org.apache.shiro.crypto",
            "cn.hutool.crypto",
            "com.alibaba.druid.filter.config",
            "org.jasypt",
            "bcprov", "bouncycastle",
            "openssl/", "crypto++", "cryptopp",
            "sodium.h", "libsodium",
            "mbedtls/", "gcrypt.h", "botan/",
            "jwt-cpp", "jwt.h", "libjwt",
            "bcrypt.h", "argon2.h",
            "hashlib", "hmac", "secrets",
            "cryptography", "Crypto.Cipher", "Crypto.Hash",
            "jwt", "PyJWT", "jose",
            "bcrypt", "passlib", "nacl",
            "werkzeug.security", "django.contrib.auth",
            "flask_jwt", "itsdangerous"
    );

    /**
     * 密码相关注解关键字集合 - 用于识别注解标记的敏感字段/方法
     * 如@Password、@Encrypted等自定义/框架注解
     */
    private static final List<String> DEFAULT_PASSWORD_ANNOTATIONS = List.of(
            "Password", "Encrypted", "Sensitive", "Secret"
    );

    /**
     * 配置文件中的密码相关键名模式集合 - 用于匹配yml/properties/xml中的敏感配置项
     * 如spring.datasource.password、jasypt.encryptor.secret等
     */
    private static final List<String> DEFAULT_CONFIG_KEY_PATTERNS = List.of(
            "password", "passwd", "pwd", "secret", "key", "salt",
            "encrypt", "jasypt", "druid", "private-key", "access-key"
    );

    // 与默认的成员变量对应

    /** 最终生效的排除目录列表（不可修改，保证线程安全） */
    private final List<String> excludedDirectories;
    /** 最终生效的扫描文件扩展名列表（不可修改） */
    private final List<String> includedExtensions;
    /** 最终生效的密码关键字列表（不可修改） */
    private final List<String> passwordKeywords;
    /** 最终生效的加密导入包模式列表（不可修改） */
    private final List<String> cryptoImportPatterns;
    /** 最终生效的密码注解关键字列表（不可修改） */
    private final List<String> passwordAnnotationKeywords;
    /** 最终生效的配置文件键名模式列表（不可修改） */
    private final List<String> configKeyPatterns;

    // 判断

    /** 是否启用JavaParser进行AST（抽象语法树）级别的精确扫描
     * AST扫描可精准识别变量/方法/类中的加密逻辑，但性能略低；关闭则仅做文本匹配 */
    private final boolean enableAstScan;

    /** 是否扫描配置文件（xml/yml/yaml/properties）
     * 关闭后仅扫描Java源码文件 */
    private final boolean scanConfigFiles;

    /** 最大单文件大小限制（字节），超过该大小的文件将被跳过扫描
     * 避免超大文件导致内存溢出或扫描性能急剧下降 */
    private final long maxFileSizeBytes;

    /** 关键字匹配正则表达式（懒加载模式，首次使用时构建，volatile保证可见性） */
    private volatile Pattern keywordPattern;

    // 无参构造

    /**
     * 无参构造器 - 使用默认配置构建扫描器配置
     * 等价于 new ScannerConfig(new Builder())
     */
    public ScannerConfig() {
        this(new Builder());
    }

    // 有参构造

    /**
     * 私有构造器 - 仅由Builder调用，完成配置参数的赋值
     * @param builder 构建器实例，包含所有自定义/默认配置
     */
    private ScannerConfig(Builder builder) {
        // 封装为不可修改列表，防止外部篡改，保证配置的不可变性
        this.excludedDirectories = Collections.unmodifiableList(builder.excludedDirectories);
        this.includedExtensions = Collections.unmodifiableList(builder.includedExtensions);
        this.passwordKeywords = Collections.unmodifiableList(builder.passwordKeywords);
        this.cryptoImportPatterns = Collections.unmodifiableList(builder.cryptoImportPatterns);
        this.passwordAnnotationKeywords = Collections.unmodifiableList(builder.passwordAnnotationKeywords);
        this.configKeyPatterns = Collections.unmodifiableList(builder.configKeyPatterns);
        this.enableAstScan = builder.enableAstScan;
        this.scanConfigFiles = builder.scanConfigFiles;
        this.maxFileSizeBytes = builder.maxFileSizeBytes;
    }

    /**
     * 获取排除目录列表
     * @return 不可修改的排除目录字符串列表
     */
    public List<String> getExcludedDirectories() {
        return excludedDirectories;
    }

    /**
     * 获取需要扫描的文件扩展名列表
     * @return 不可修改的文件扩展名字符串列表
     */
    public List<String> getIncludedExtensions() {
        return includedExtensions;
    }

    /**
     * 获取密码关键字列表
     * @return 不可修改的密码关键字字符串列表
     */
    public List<String> getPasswordKeywords() {
        return passwordKeywords;
    }

    /**
     * 获取加密相关导入包模式列表
     * @return 不可修改的导入包模式字符串列表
     */
    public List<String> getCryptoImportPatterns() {
        return cryptoImportPatterns;
    }

    /**
     * 获取密码注解关键字列表
     * @return 不可修改的注解关键字字符串列表
     */
    public List<String> getPasswordAnnotationKeywords() {
        return passwordAnnotationKeywords;
    }

    /**
     * 获取配置文件键名模式列表
     * @return 不可修改的配置键名模式字符串列表
     */
    public List<String> getConfigKeyPatterns() {
        return configKeyPatterns;
    }

    /**
     * 判断是否启用AST扫描
     * @return true=启用，false=禁用
     */
    public boolean isEnableAstScan() {
        return enableAstScan;
    }

    /**
     * 判断是否扫描配置文件
     * @return true=扫描，false=不扫描
     */
    public boolean isScanConfigFiles() {
        return scanConfigFiles;
    }

    /**
     * 获取最大单文件大小限制
     * @return 字节数，默认5MB（5*1024*1024）
     */
    public long getMaxFileSizeBytes() {
        return maxFileSizeBytes;
    }

    /**
     * 获取密码关键字匹配的正则表达式（懒加载+线程安全）
     * <p>
     * 正则规则：
     * 1. (?i)：不区分大小写匹配
     * 2. Pattern.quote()：对关键字转义，避免特殊字符（如+、*）导致正则失效
     * 3. 竖线|：多关键字或匹配
     * 4. 懒加载：首次调用时构建，避免初始化开销
     * 5. 同步块：保证多线程环境下仅构建一次
     * </p>
     * @return 编译后的关键字匹配正则Pattern
     */
    public Pattern getKeywordPattern() {
        // 双重检查锁（DCL）实现懒加载，volatile保证keywordPattern的可见性
        if (keywordPattern == null) {
            synchronized (this) {
                if (keywordPattern == null) {
                    // 将所有关键字转义后拼接为正则表达式
                    String joined = String.join("|", passwordKeywords.stream()
                            .map(keyword -> "\\b" + Pattern.quote(keyword) + "\\b")
                            .toList());
                    // 单词边界：避免 description 命中 des、HashMap 命中 hash、design 命中 sign
                    keywordPattern = Pattern.compile("(?i)(" + joined + ")");
                }
            }
        }
        return keywordPattern;
    }

    /**
     * 判断指定目录名是否需要排除扫描
     * @param dirName 目录名（如"target"、".git"）
     * @return true=排除，false=不排除
     */
    public boolean isDirectoryExcluded(String dirName) {
        return excludedDirectories.stream()
                .anyMatch(excluded -> excluded.equalsIgnoreCase(dirName)); // 忽略大小写匹配
    }

    /**
     * 判断指定文件扩展名是否需要纳入扫描范围
     * @param extension 文件扩展名（可能带点，如".java"或"java"）
     * @return true=需要扫描，false=不需要扫描
     */
    public boolean isExtensionIncluded(String extension) {
        // 空扩展名直接排除
        if (extension == null || extension.isEmpty()) {
            return false;
        }
        // 统一处理扩展名格式（去掉前缀的点）
        String ext = extension.startsWith(".") ? extension.substring(1) : extension;
        // 忽略大小写匹配
        return includedExtensions.stream()
                .anyMatch(included -> included.equalsIgnoreCase(ext));
    }

    /**
     * 获取ScannerConfig的构建器实例
     * @return Builder实例，用于自定义配置
     */
    public static Builder builder() {
        return new Builder();
    }

    // 内部类Builder

    /**
     * ScannerConfig的建造者类
     * <p>
     * 提供链式调用的配置方式，所有配置项均有默认值，支持：
     * 1. 覆盖/追加排除目录
     * 2. 覆盖扫描文件扩展名
     * 3. 覆盖/追加密码关键字
     * 4. 配置AST扫描开关
     * 5. 配置配置文件扫描开关
     * 6. 配置最大文件大小限制
     * 7. 构建前自动去重关键字（保持顺序）
     * </p>
     */
    public static class Builder {

        // 构建器内部的配置项，初始化为默认值
        private List<String> excludedDirectories = new ArrayList<>(DEFAULT_EXCLUDED_DIRS);
        private List<String> includedExtensions = new ArrayList<>(DEFAULT_INCLUDED_EXTENSIONS);
        private List<String> passwordKeywords = new ArrayList<>(DEFAULT_PASSWORD_KEYWORDS);
        private List<String> cryptoImportPatterns = new ArrayList<>(DEFAULT_CRYPTO_IMPORTS);
        private List<String> passwordAnnotationKeywords = new ArrayList<>(DEFAULT_PASSWORD_ANNOTATIONS);
        private List<String> configKeyPatterns = new ArrayList<>(DEFAULT_CONFIG_KEY_PATTERNS);
        /** 默认启用AST扫描 */
        private boolean enableAstScan = true;
        /** 默认扫描配置文件 */
        private boolean scanConfigFiles = true;
        /** 默认最大文件大小：5MB */
        private long maxFileSizeBytes = 5 * 1024 * 1024;

        /**
         * 覆盖排除目录列表（替换默认值）
         * @param dirs 自定义排除目录列表
         * @return Builder实例（链式调用）
         */
        public Builder excludedDirectories(List<String> dirs) {
            this.excludedDirectories = new ArrayList<>(dirs);
            return this;
        }

        /**
         * 追加单个排除目录（基于默认列表）
         * @param dir 要追加的排除目录名
         * @return Builder实例（链式调用）
         */
        public Builder addExcludedDirectory(String dir) {
            this.excludedDirectories.add(dir);
            return this;
        }

        /**
         * 覆盖扫描文件扩展名列表（替换默认值）
         * @param extensions 自定义扫描扩展名列表
         * @return Builder实例（链式调用）
         */
        public Builder includedExtensions(List<String> extensions) {
            this.includedExtensions = new ArrayList<>(extensions);
            return this;
        }

        /**
         * 覆盖密码关键字列表（替换默认值）
         * @param keywords 自定义密码关键字列表
         * @return Builder实例（链式调用）
         */
        public Builder passwordKeywords(List<String> keywords) {
            this.passwordKeywords = new ArrayList<>(keywords);
            return this;
        }

        /**
         * 追加单个密码关键字（基于默认列表）
         * @param keyword 要追加的密码关键字
         * @return Builder实例（链式调用）
         */
        public Builder addPasswordKeyword(String keyword) {
            this.passwordKeywords.add(keyword);
            return this;
        }

        /**
         * 配置是否启用AST扫描
         * @param enable true=启用，false=禁用
         * @return Builder实例（链式调用）
         */
        public Builder enableAstScan(boolean enable) {
            this.enableAstScan = enable;
            return this;
        }

        /**
         * 配置是否扫描配置文件
         * @param scan true=扫描，false=不扫描
         * @return Builder实例（链式调用）
         */
        public Builder scanConfigFiles(boolean scan) {
            this.scanConfigFiles = scan;
            return this;
        }

        /**
         * 配置最大单文件大小限制
         * @param maxBytes 字节数（如10*1024*1024表示10MB）
         * @return Builder实例（链式调用）
         */
        public Builder maxFileSizeBytes(long maxBytes) {
            this.maxFileSizeBytes = maxBytes;
            return this;
        }

        /**
         * 构建ScannerConfig实例
         * <p>
         * 构建前会对密码关键字去重（使用LinkedHashSet保证顺序），
         * 最终生成的ScannerConfig实例所有配置项均为不可修改状态
         * </p>
         * @return 不可变的ScannerConfig配置实例
         */
        public ScannerConfig build() {
            // 关键字去重：LinkedHashSet保证去重且保留插入顺序
            this.passwordKeywords = new ArrayList<>(new LinkedHashSet<>(passwordKeywords));
            return new ScannerConfig(this);
        }
    }
}