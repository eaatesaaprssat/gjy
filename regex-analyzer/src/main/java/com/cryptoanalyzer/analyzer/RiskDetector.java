package com.cryptoanalyzer.analyzer;

import com.cryptoanalyzer.analyzer.model.CryptoAlgorithm;
import com.cryptoanalyzer.analyzer.model.RiskFinding;
import com.cryptoanalyzer.analyzer.model.RiskLevel;
import com.cryptoanalyzer.analyzer.support.CodeMeta;
import com.cryptoanalyzer.analyzer.support.LanguageCryptoApiDetector;
import com.cryptoanalyzer.model.FileScanResult;
import com.cryptoanalyzer.model.ProjectScanResult;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 安全风险检测器。
 * <p>
 * 弱算法（MD5/DES/ECB）按各语言真实 API 调用识别，硬编码密钥等仍按模式检测。
 * </p>
 */
public class RiskDetector {

    private static final Pattern ECB_MODE = Pattern.compile(
            "(?i)/ECB/|AES/ECB|DES/ECB|SM4/ECB|\"AES/ECB|EVP_aes_.*_ecb|MODE_ECB|modes\\.ECB");
    private static final Pattern HARDCODED_KEY = Pattern.compile(
            "(?i)(secret[Kk]ey|private[Kk]ey|api[Kk]ey|password|passwd|pwd|salt|token|jwtSecret|SECRET_KEY)\\s*[=:]\\s*"
                    + "[\"'][^\"'$\\{\\}]{4,}[\"']|const\\s+(char\\s*\\*|std::string\\s+)\\w*(secret|key|password)");
    private static final Pattern JWT_NONE_ALG = Pattern.compile(
            "(?i)algorithm\\s*\\(\\s*[\"']none[\"']|setAlgorithm\\s*\\(\\s*[\"']none[\"']|JWT_ALG_NONE|"
                    + "algorithms\\s*=\\s*\\[[\"']none[\"']\\]|verify_signature\\s*=\\s*False");
    private static final Pattern RSA_WEAK_KEY = Pattern.compile(
            "(?i)initialize\\s*\\(\\s*(512|1024)\\s*\\)|RSA_generate_key\\s*\\(\\s*(512|1024)");
    private static final Pattern STATIC_IV = Pattern.compile(
            "(?i)new\\s+IvParameterSpec\\s*\\(\\s*[\"'][0-9a-fA-F]+[\"']\\s*\\)|"
                    + "unsigned\\s+char\\s+iv\\[\\]\\s*=\\s*\\{");

    public List<RiskFinding> detect(ProjectScanResult scanResult,
                                    Map<Path, List<CodeMeta.ClassMeta>> projectMeta) {
        List<RiskFinding> findings = new ArrayList<>();

        for (List<CodeMeta.ClassMeta> metas : projectMeta.values()) {
            for (CodeMeta.ClassMeta classMeta : metas) {
                for (CodeMeta.MethodMeta method : classMeta.getMethods()) {
                    detectInMethod(classMeta, method, findings);
                }
            }
        }

        for (FileScanResult fileResult : scanResult.getMatchedFileResults()) {
            for (var match : fileResult.getMatches()) {
                String line = match.getMatchedLine();
                detectInLine(fileResult.getFilePath(), match.getLineNumber(), line, findings);
            }
        }

        return deduplicateFindings(findings);
    }

    private void detectInMethod(CodeMeta.ClassMeta classMeta, CodeMeta.MethodMeta method,
                                List<RiskFinding> findings) {
        String body = method.getBodyText();
        Path file = classMeta.getFilePath();
        int line = method.getBeginLine();

        for (LanguageCryptoApiDetector.Detection detection
                : LanguageCryptoApiDetector.detect(classMeta, method)) {
            switch (detection.algorithm()) {
                case MD5 -> addFinding(findings, file, line, body, RiskLevel.HIGH,
                        "MD5 哈希使用", CryptoAlgorithm.MD5,
                        "MD5 存在碰撞攻击风险，禁止用于密码存储或签名，请改用 BCrypt/SCrypt/Argon2");
                case SHA1 -> addFinding(findings, file, line, body, RiskLevel.HIGH,
                        "SHA-1 密码哈希", CryptoAlgorithm.SHA1,
                        "SHA-1 不应用于密码存储，请改用 BCrypt 或 Argon2");
                case DES, DES3 -> addFinding(findings, file, line, body, RiskLevel.HIGH,
                        "DES/3DES 加密", CryptoAlgorithm.DES,
                        "DES 密钥长度仅 56 位，已被暴力破解，请迁移至 AES-256-GCM");
                case RC4 -> addFinding(findings, file, line, body, RiskLevel.HIGH,
                        "RC4 流加密", CryptoAlgorithm.RC4,
                        "RC4 已被彻底破解，请迁移至 AES-GCM 或 ChaCha20-Poly1305");
                case AES, SM4 -> {
                    if (ECB_MODE.matcher(body).find()) {
                        addFinding(findings, file, line, body, RiskLevel.HIGH,
                                "ECB 加密模式", detection.algorithm(),
                                "ECB 模式不安全，相同明文产生相同密文，请改用 GCM 或 CBC（含 HMAC）");
                    }
                }
                default -> {
                }
            }
        }

        checkPattern(findings, HARDCODED_KEY, body, file, line, RiskLevel.CRITICAL,
                "硬编码密钥/密码", CryptoAlgorithm.UNKNOWN,
                "密钥/密码不应硬编码在源码中，请使用环境变量、密钥管理服务或加密配置");
        checkPattern(findings, JWT_NONE_ALG, body, file, line, RiskLevel.CRITICAL,
                "JWT none 算法", CryptoAlgorithm.JWT,
                "JWT 禁止使用 none 算法，应使用 HS256/RS256 等强签名算法");
        checkPattern(findings, RSA_WEAK_KEY, body, file, line, RiskLevel.HIGH,
                "RSA 弱密钥长度", CryptoAlgorithm.RSA,
                "RSA 密钥长度应 ≥ 2048 位，推荐 4096 位");
        checkPattern(findings, STATIC_IV, body, file, line, RiskLevel.MEDIUM,
                "静态 IV 向量", CryptoAlgorithm.AES,
                "IV 应每次加密随机生成，不应硬编码或固定");
    }

    private void detectInLine(Path file, int lineNum, String line, List<RiskFinding> findings) {
        checkPattern(findings, HARDCODED_KEY, line, file, lineNum, RiskLevel.CRITICAL,
                "硬编码密钥/密码", CryptoAlgorithm.UNKNOWN,
                "密钥/密码不应硬编码，请外部化配置");
        checkPattern(findings, ECB_MODE, line, file, lineNum, RiskLevel.HIGH,
                "ECB 加密模式", CryptoAlgorithm.AES,
                "请改用 AES-GCM 模式");
    }

    private void addFinding(List<RiskFinding> findings, Path file, int line, String text,
                            RiskLevel level, String riskType, CryptoAlgorithm algorithm,
                            String recommendation) {
        findings.add(new RiskFinding(
                level, riskType,
                String.format("在 %s 中发现 %s", classNameFromPath(file), riskType),
                file, line, truncate(text, 100), algorithm, recommendation
        ));
    }

    private void checkPattern(List<RiskFinding> findings, Pattern pattern, String text,
                              Path file, int line, RiskLevel level, String riskType,
                              CryptoAlgorithm algorithm, String recommendation) {
        Matcher matcher = pattern.matcher(text);
        if (matcher.find()) {
            addFinding(findings, file, line, text, level, riskType, algorithm, recommendation);
        }
    }

    private String classNameFromPath(Path file) {
        String name = file.getFileName().toString();
        int dot = name.lastIndexOf('.');
        return dot > 0 ? name.substring(0, dot) : name;
    }

    private String truncate(String text, int max) {
        String oneLine = text.replaceAll("\\s+", " ");
        return oneLine.length() <= max ? oneLine : oneLine.substring(0, max - 3) + "...";
    }

    private List<RiskFinding> deduplicateFindings(List<RiskFinding> findings) {
        return findings.stream().distinct().toList();
    }
}
