package com.cryptoanalyzer.rules;

import com.cryptoanalyzer.analyzer.model.BusinessScenario;
import com.cryptoanalyzer.analyzer.model.CryptoAlgorithm;
import com.cryptoanalyzer.analyzer.model.CryptoResult;
import com.cryptoanalyzer.model.CodeMatch;
import com.cryptoanalyzer.model.FileScanResult;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * JWT 规则。
 * <p>
 * 检测 JWT 生成/解析逻辑，识别 none 算法、硬编码密钥、弱 HMAC 密钥等风险。
 * </p>
 */
public class JWTRule extends AbstractRule {

    private static final Pattern JWT_USAGE = Pattern.compile(
            "(?i)\\bJWT\\b|Jwts\\.|JsonWebToken|io\\.jsonwebtoken|com\\.auth0\\.jwt|JwtUtil|TokenUtil|jwt\\.encode|jwt\\.decode");
    private static final Pattern NONE_ALG = Pattern.compile(
            "(?i)algorithm\\s*\\(\\s*[\"']none[\"']|SignatureAlgorithm\\.NONE|setAlgorithm\\s*\\(\\s*[\"']none");
    private static final Pattern HARDCODED_SECRET = Pattern.compile(
            "(?i)(secret|signingKey|jwtSecret|tokenSecret)\\s*[=:]\\s*[\"'][^\"'$\\{\\}]{4,}[\"']");
    private static final Pattern WEAK_HS256_KEY = Pattern.compile(
            "(?i)setSigningKey\\s*\\(\\s*[\"'][^\"']{1,15}[\"']");

    @Override
    public String getId() {
        return "RULE-JWT-001";
    }

    @Override
    public String getName() {
        return "JWT 令牌规则";
    }

    @Override
    public String getDescription() {
        return "检测 JWT 令牌的使用，识别 none 算法、硬编码密钥等安全问题";
    }

    @Override
    public int getPriority() {
        return 15;
    }

    @Override
    public boolean appliesTo(FileScanResult fileResult) {
        return fileResult.getMatches().stream()
                .anyMatch(m -> matches(JWT_USAGE, fullContext(fileResult, m)));
    }

    @Override
    public RuleResult evaluate(FileScanResult fileResult, CodeMatch codeMatch) {
        String context = fullContext(fileResult, codeMatch);

        if (!matches(JWT_USAGE, context)) {
            return info(fileResult, codeMatch, "非 JWT 相关代码，跳过");
        }

        if (matches(NONE_ALG, context)) {
            return finding(fileResult, codeMatch, RuleResult.Severity.CRITICAL,
                    "JWT 使用了 none 算法：攻击者可伪造任意令牌",
                    "禁止使用 none 算法，改用 HS256（密钥 ≥ 256 位）或 RS256");
        }

        if (matches(HARDCODED_SECRET, context)) {
            return finding(fileResult, codeMatch, RuleResult.Severity.CRITICAL,
                    "JWT 签名密钥硬编码在源码中",
                    "将 JWT 密钥存储在环境变量或密钥管理服务中，生产环境定期轮换");
        }

        if (matches(WEAK_HS256_KEY, context)) {
            return finding(fileResult, codeMatch, RuleResult.Severity.HIGH,
                    "JWT HMAC 密钥长度过短（< 128 位）",
                    "HS256 密钥长度应 ≥ 256 位（32 字节），使用 SecureRandom 生成");
        }

        if (containsIgnoreCase(context, "RS256") || containsIgnoreCase(context, "ES256")) {
            return info(fileResult, codeMatch,
                    "使用 RS256/ES256 非对称签名，安全性较好，请妥善保管私钥");
        }

        return finding(fileResult, codeMatch, RuleResult.Severity.MEDIUM,
                "检测到 JWT 使用，请确认签名算法、密钥管理和过期策略",
                "设置合理的 exp 过期时间，启用 refresh token 机制，避免在 JWT 中存储敏感信息");
    }

    @Override
    public List<RuleResult> evaluateCrypto(CryptoResult cryptoResult) {
        List<RuleResult> results = new ArrayList<>();
        long jwtCount = cryptoResult.getApiUsages().stream()
                .filter(a -> a.getAlgorithm() == CryptoAlgorithm.JWT).count();
        if (jwtCount > 0) {
            results.add(globalFinding(cryptoResult, RuleResult.Severity.INFO,
                    "检测到 " + jwtCount + " 处 JWT API 使用，请确认签名算法和密钥管理", ""));
        }
        cryptoResult.getCallChains().stream()
                .filter(c -> c.getScenario() == BusinessScenario.TOKEN)
                .forEach(chain -> results.add(globalFinding(cryptoResult,
                        mapChainRisk(chain.getRiskLevel()),
                        "Token 业务调用链: " + chain.getChainDescription(),
                        "确认 JWT 密钥长度 ≥ 256 位且设置合理过期时间")));
        return results;
    }

    private RuleResult.Severity mapChainRisk(com.cryptoanalyzer.analyzer.model.RiskLevel level) {
        return switch (level) {
            case CRITICAL -> RuleResult.Severity.CRITICAL;
            case HIGH -> RuleResult.Severity.HIGH;
            case MEDIUM -> RuleResult.Severity.MEDIUM;
            case LOW -> RuleResult.Severity.LOW;
            default -> RuleResult.Severity.INFO;
        };
    }
}
