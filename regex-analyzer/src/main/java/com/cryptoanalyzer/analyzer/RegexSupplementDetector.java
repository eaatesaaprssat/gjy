package com.cryptoanalyzer.analyzer;

import com.cryptoanalyzer.analyzer.model.CryptoAlgorithm;
import com.cryptoanalyzer.analyzer.model.RiskFinding;
import com.cryptoanalyzer.analyzer.model.RiskLevel;
import com.cryptoanalyzer.model.FileScanResult;
import com.cryptoanalyzer.model.ProjectScanResult;
import com.cryptoanalyzer.util.FileUtils;
import com.cryptoanalyzer.util.SourceFileType;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * Low-confidence regex fallback used after API-aware analysis. It deliberately
 * does not require imports so it can find wrappers, aliases and incomplete code.
 */
public final class RegexSupplementDetector {
    private static final List<RegexRule> RULES = List.of(
            rule("MD5", "(?i)\\bMD5\\b|hashlib\\.md5\\s*\\(|EVP_md5\\s*\\(|DigestUtils\\.md5", CryptoAlgorithm.MD5,
                    "MD5存在碰撞风险，请确认用途并迁移到SHA-256以上或密码专用KDF"),
            rule("SHA-1", "(?i)\\bSHA-?1\\b|hashlib\\.sha1\\s*\\(|EVP_sha1\\s*\\(", CryptoAlgorithm.SHA1,
                    "SHA-1已不适合安全签名和密码存储，请迁移到更强算法"),
            rule("DES/3DES", "(?i)\\b(?:DES|3DES|DESede|TripleDES)\\b|EVP_des_(?:ecb|cbc|cfb|ofb)", CryptoAlgorithm.DES,
                    "DES/3DES安全强度不足，请迁移到AES-GCM或SM4-GCM"),
            rule("RC4", "(?i)\\b(?:RC4|ARCFOUR|ARC4)\\b", CryptoAlgorithm.RC4,
                    "RC4已不安全，请迁移到AES-GCM或ChaCha20-Poly1305"),
            rule("ECB模式", "(?i)(?:/|_|\\b)(?:AES|SM4|DES)?[-_/]?(?:MODE_)?ECB(?:/|_|\\b)|modes\\.ECB", CryptoAlgorithm.AES,
                    "ECB模式不能隐藏明文结构，请使用带认证的加密模式"),
            rule("JWT none算法", "(?i)(?:alg|algorithm)\\s*[=:,(]\\s*[\"']none[\"']|JWT_ALG_NONE|verify_signature\\s*[=:]\\s*False", CryptoAlgorithm.JWT,
                    "JWT必须校验签名并限制允许的强签名算法"),
            rule("不安全TLS版本", "(?i)\\bSSLv[23]\\b|[\"']TLSv1(?:[._]?[01])?[\"']|\\bTLSv1[._][01]\\b|PROTOCOL_(?:SSLv23|TLSv1(?:_1)?)\\b", CryptoAlgorithm.UNKNOWN,
                    "禁用SSLv2/SSLv3/TLS 1.0/TLS 1.1，仅允许TLS 1.2及以上")
    );

    public List<RiskFinding> detect(ProjectScanResult scanResult) {
        List<RiskFinding> findings = new ArrayList<>();
        for (FileScanResult file : scanResult.getFileResults()) {
            String extension = file.getFileExtension();
            if (!SourceFileType.isJava(extension)
                    && !SourceFileType.isCpp(extension)
                    && !SourceFileType.isPython(extension)) {
                continue;
            }
            scanFile(file.getFilePath(), findings);
        }
        return findings.stream().distinct().toList();
    }

    private void scanFile(Path file, List<RiskFinding> findings) {
        try {
            List<String> lines = FileUtils.readAllLines(file);
            boolean inBlockComment = false;
            for (int index = 0; index < lines.size(); index++) {
                String line = lines.get(index);
                String trimmed = line.trim();
                if (inBlockComment) {
                    if (trimmed.contains("*/")) inBlockComment = false;
                    continue;
                }
                if (trimmed.startsWith("/*")) {
                    if (!trimmed.contains("*/")) inBlockComment = true;
                    continue;
                }
                if (trimmed.isEmpty() || trimmed.startsWith("//") || trimmed.startsWith("#")
                        || trimmed.startsWith("*")) {
                    continue;
                }
                for (RegexRule rule : RULES) {
                    if (rule.pattern().matcher(line).find()) {
                        findings.add(new RiskFinding(
                                RiskLevel.LOW, "正则补充：" + rule.name(),
                                "正则兜底命中" + rule.name() + "（需结合上下文复核）",
                                file, index + 1, truncate(line, 180), rule.algorithm(), rule.recommendation()));
                    }
                }
            }
        } catch (IOException ignored) {
            // The primary scanner already records unreadable files; fallback must not abort a task.
        }
    }

    private static RegexRule rule(String name, String regex, CryptoAlgorithm algorithm, String recommendation) {
        return new RegexRule(name, Pattern.compile(regex), algorithm, recommendation);
    }

    private static String truncate(String text, int max) {
        String oneLine = text.replaceAll("\\s+", " ").trim();
        return oneLine.length() <= max ? oneLine : oneLine.substring(0, max - 3) + "...";
    }

    private record RegexRule(String name, Pattern pattern, CryptoAlgorithm algorithm, String recommendation) { }
}
