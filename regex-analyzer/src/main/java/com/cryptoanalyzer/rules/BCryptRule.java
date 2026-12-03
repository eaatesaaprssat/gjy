package com.cryptoanalyzer.rules;

import com.cryptoanalyzer.analyzer.model.CryptoAlgorithm;
import com.cryptoanalyzer.analyzer.model.CryptoResult;
import com.cryptoanalyzer.model.CodeMatch;
import com.cryptoanalyzer.model.FileScanResult;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * BCrypt 密码哈希规则。
 * <p>
 * 检测 BCryptPasswordEncoder 的使用情况：
 * 正确使用给出 INFO，缺失 BCrypt 但存在密码逻辑时给出 HIGH 警告。
 * </p>
 */
public class BCryptRule extends AbstractRule {

    private static final Pattern BCRYPT_USAGE = Pattern.compile(
            "(?i)BCryptPasswordEncoder|BCrypt\\.hashpw|BCrypt\\.checkpw|bcrypt|"
                    + "BCryptOpenAlgorithmProvider|BCryptHashPassword|bcrypt_");
    private static final Pattern PASSWORD_ENCODER = Pattern.compile(
            "(?i)PasswordEncoder|passwordEncoder\\.encode|passwordEncoder\\.matches|"
                    + "hashPassword|verifyPassword|checkPassword");
    private static final Pattern WEAK_PASSWORD_HASH = Pattern.compile(
            "(?i)MD5|SHA-?1|MessageDigest|DigestUtils|md5Hex|sha1Hex|MD5_Init|EVP_md5");

    @Override
    public String getId() {
        return "RULE-BCRYPT-001";
    }

    @Override
    public String getName() {
        return "BCrypt 密码哈希规则";
    }

    @Override
    public String getDescription() {
        return "检测 BCrypt 密码哈希的正确使用，识别弱哈希替代方案";
    }

    @Override
    public int getPriority() {
        return 10;
    }

    @Override
    public boolean appliesTo(FileScanResult fileResult) {
        if (!isSourceFile(fileResult)) {
            return false;
        }
        return fileResult.getMatches().stream().anyMatch(m -> {
            String ctx = fullContext(fileResult, m);
            return matches(BCRYPT_USAGE, ctx)
                    || matches(PASSWORD_ENCODER, ctx)
                    || matches(WEAK_PASSWORD_HASH, ctx);
        });
    }

    @Override
    public RuleResult evaluate(FileScanResult fileResult, CodeMatch codeMatch) {
        String context = fullContext(fileResult, codeMatch);

        if (matches(BCRYPT_USAGE, context)) {
            if (containsIgnoreCase(context, "new BCryptPasswordEncoder()")
                    && !containsIgnoreCase(context, "BCryptPasswordEncoder(1")) {
                return finding(fileResult, codeMatch, RuleResult.Severity.LOW,
                        "使用 BCryptPasswordEncoder 默认强度（strength=10），建议生产环境设为 12",
                        "new BCryptPasswordEncoder(12)");
            }
            return info(fileResult, codeMatch,
                    "正确使用 BCrypt 进行密码哈希，符合安全最佳实践");
        }

        if (matches(PASSWORD_ENCODER, context) && !matches(BCRYPT_USAGE, context)) {
            return finding(fileResult, codeMatch, RuleResult.Severity.MEDIUM,
                    "使用了 PasswordEncoder 但未明确为 BCrypt，请确认具体实现",
                    "注入 BCryptPasswordEncoder 作为 PasswordEncoder 实现");
        }

        if (matches(WEAK_PASSWORD_HASH, context)
                && (containsIgnoreCase(context, "password")
                || containsIgnoreCase(context, "passwd")
                || containsIgnoreCase(codeMatch.getMatchedKeyword(), "password"))) {
            return finding(fileResult, codeMatch, RuleResult.Severity.HIGH,
                    "密码处理使用了 MD5/SHA 等弱哈希算法，存在严重安全风险",
                    "替换为 BCryptPasswordEncoder 或 SCryptPasswordEncoder");
        }

        return info(fileResult, codeMatch, "非 BCrypt 相关代码，跳过");
    }

    @Override
    public List<RuleResult> evaluateCrypto(CryptoResult cryptoResult) {
        List<RuleResult> results = new ArrayList<>();
        boolean hasBcrypt = cryptoResult.getApiUsages().stream()
                .anyMatch(a -> a.getAlgorithm() == CryptoAlgorithm.BCrypt);
        boolean hasWeakHash = cryptoResult.getApiUsages().stream()
                .anyMatch(a -> a.getAlgorithm() == CryptoAlgorithm.MD5
                        || a.getAlgorithm() == CryptoAlgorithm.SHA1);

        if (hasWeakHash) {
            results.add(globalFinding(cryptoResult, RuleResult.Severity.HIGH,
                    "Analyzer 检测到 MD5/SHA1 弱哈希 API 使用",
                    "替换为 BCryptPasswordEncoder"));
        }
        if (hasBcrypt && !hasWeakHash) {
            results.add(globalFinding(cryptoResult, RuleResult.Severity.INFO,
                    "项目使用 BCrypt 进行密码哈希，符合安全最佳实践", ""));
        }
        return results;
    }
}
