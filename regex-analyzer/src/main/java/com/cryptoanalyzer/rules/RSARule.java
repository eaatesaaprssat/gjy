package com.cryptoanalyzer.rules;

import com.cryptoanalyzer.analyzer.model.CryptoAlgorithm;
import com.cryptoanalyzer.analyzer.model.CryptoResult;
import com.cryptoanalyzer.model.CodeMatch;
import com.cryptoanalyzer.model.FileScanResult;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * RSA 非对称加密规则。
 * <p>
 * 检测 RSA 密钥生成、加密/签名操作，识别弱密钥长度、不安全的 PKCS1 填充等风险。
 * </p>
 */
public class RSARule extends AbstractRule {

    private static final Pattern RSA_USAGE = Pattern.compile(
            "(?i)\\bRSA\\b|KeyPairGenerator\\.getInstance\\s*\\(\\s*[\"']RSA|RSAPublicKey|RSAPrivateKey|"
                    + "Cipher\\.getInstance\\s*\\(\\s*[\"']RSA|RSA_generate_key|RSA_new|RSA\\.generate");
    private static final Pattern WEAK_KEY_SIZE = Pattern.compile(
            "(?i)initialize\\s*\\(\\s*(512|1024)\\s*\\)|KEY_SIZE\\s*=\\s*(512|1024)|"
                    + "RSA_generate_key\\s*\\(\\s*(512|1024)");
    private static final Pattern PKCS1_PADDING = Pattern.compile(
            "(?i)RSA/ECB/PKCS1Padding|RSA/None/PKCS1Padding");
    private static final Pattern OAEP_PADDING = Pattern.compile(
            "(?i)RSA/ECB/OAEPWithSHA-256AndMGF1Padding|OAEP");

    @Override
    public String getId() {
        return "RULE-RSA-001";
    }

    @Override
    public String getName() {
        return "RSA 非对称加密规则";
    }

    @Override
    public String getDescription() {
        return "检测 RSA 加密/签名使用，识别弱密钥长度和不安全填充模式";
    }

    @Override
    public int getPriority() {
        return 25;
    }

    @Override
    public boolean appliesTo(FileScanResult fileResult) {
        return isSourceFile(fileResult)
                && fileResult.getMatches().stream()
                .anyMatch(m -> matches(RSA_USAGE, fullContext(fileResult, m)));
    }

    @Override
    public RuleResult evaluate(FileScanResult fileResult, CodeMatch codeMatch) {
        String context = fullContext(fileResult, codeMatch);

        if (!matches(RSA_USAGE, context)) {
            return info(fileResult, codeMatch, "非 RSA 相关代码，跳过");
        }

        if (matches(WEAK_KEY_SIZE, context)) {
            return finding(fileResult, codeMatch, RuleResult.Severity.HIGH,
                    "RSA 密钥长度过短（≤ 1024 位），可被因子分解攻击",
                    "RSA 密钥长度应 ≥ 2048 位，推荐 4096 位");
        }

        if (matches(PKCS1_PADDING, context) && !matches(OAEP_PADDING, context)) {
            return finding(fileResult, codeMatch, RuleResult.Severity.MEDIUM,
                    "RSA 使用了 PKCS1Padding，存在 Bleichenbacher 等攻击风险",
                    "加密场景改用 RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        }

        if (matches(OAEP_PADDING, context)) {
            return info(fileResult, codeMatch,
                    "RSA 使用 OAEP 填充，符合安全最佳实践");
        }

        return finding(fileResult, codeMatch, RuleResult.Severity.MEDIUM,
                "检测到 RSA 使用，请确认密钥长度 ≥ 2048 且使用 OAEP 填充",
                "私钥应安全存储，禁止在日志中输出私钥或明文");
    }

    @Override
    public List<RuleResult> evaluateCrypto(CryptoResult cryptoResult) {
        List<RuleResult> results = new ArrayList<>();
        cryptoResult.getApiUsages().stream()
                .filter(a -> a.getAlgorithm() == CryptoAlgorithm.RSA)
                .forEach(api -> results.add(globalFinding(cryptoResult, RuleResult.Severity.MEDIUM,
                        "RSA API: " + api.getClassName() + "." + api.getMethodName(),
                        "确认密钥长度 ≥ 2048 且使用 OAEP 填充")));
        return results;
    }
}
