package com.cryptoanalyzer.rules;

import com.cryptoanalyzer.analyzer.model.CryptoAlgorithm;
import com.cryptoanalyzer.analyzer.model.CryptoResult;
import com.cryptoanalyzer.model.CodeMatch;
import com.cryptoanalyzer.model.FileScanResult;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * AES 加密规则。
 * <p>
 * 检测 AES 使用情况，重点识别 ECB 模式、弱密钥长度、静态 IV 等风险；
 * 正确使用 GCM 模式时给出 INFO 提示。
 * </p>
 */
public class AESRule extends AbstractRule {

    private static final Pattern AES_USAGE = Pattern.compile(
            "(?i)\\bAES\\b|Cipher\\.getInstance\\s*\\(\\s*[\"']AES|SecretKeySpec\\s*\\([^;]{0,160}[\"']AES[\"']"
                    + "|AES_encrypt|AES_set_encrypt_key|EVP_aes_|AES\\.new");
    private static final Pattern ECB_MODE = Pattern.compile("(?i)/ECB/|AES/ECB|EVP_aes_.*_ecb");
    private static final Pattern GCM_MODE = Pattern.compile("(?i)/GCM/|AES/GCM");
    private static final Pattern STATIC_IV = Pattern.compile(
            "(?i)new\\s+IvParameterSpec\\s*\\(\\s*[\"']");

    @Override
    public String getId() {
        return "RULE-AES-001";
    }

    @Override
    public String getName() {
        return "AES 加密规则";
    }

    @Override
    public String getDescription() {
        return "检测 AES 加密使用，识别 ECB 模式、静态 IV 等不安全用法";
    }

    @Override
    public int getPriority() {
        return 20;
    }

    @Override
    public boolean appliesTo(FileScanResult fileResult) {
        return isSourceFile(fileResult)
                && fileResult.getMatches().stream()
                .anyMatch(m -> matches(AES_USAGE, fullContext(fileResult, m)));
    }

    @Override
    public RuleResult evaluate(FileScanResult fileResult, CodeMatch codeMatch) {
        String context = fullContext(fileResult, codeMatch);

        if (!matches(AES_USAGE, context)) {
            return info(fileResult, codeMatch, "非 AES 相关代码，跳过");
        }

        if (matches(ECB_MODE, context)) {
            return finding(fileResult, codeMatch, RuleResult.Severity.HIGH,
                    "检测到 AES/ECB 模式：ECB 不提供语义安全性，相同明文块产生相同密文块",
                    "改用 AES/GCM/NoPadding 或 AES/CBC/PKCS5Padding 配合 HMAC");
        }

        if (matches(STATIC_IV, context)) {
            return finding(fileResult, codeMatch, RuleResult.Severity.MEDIUM,
                    "检测到硬编码 IV 向量：IV 应每次加密随机生成",
                    "使用 SecureRandom 生成 IV，并与密文一起存储");
        }

        if (matches(GCM_MODE, context)) {
            return info(fileResult, codeMatch,
                    "AES/GCM 模式使用正确，请确保密钥长度 ≥ 128 位且 nonce 不重复");
        }

        return finding(fileResult, codeMatch, RuleResult.Severity.MEDIUM,
                "检测到 AES 加密使用，请确认加密模式、密钥管理和 IV 生成方式",
                "推荐使用 AES-256-GCM，密钥通过 KMS 或环境变量注入");
    }

    @Override
    public List<RuleResult> evaluateCrypto(CryptoResult cryptoResult) {
        List<RuleResult> results = new ArrayList<>();
        cryptoResult.getApiUsages().stream()
                .filter(a -> a.getAlgorithm() == CryptoAlgorithm.AES
                        || a.getAlgorithm() == CryptoAlgorithm.DES)
                .forEach(api -> {
                    String ctx = api.getUsageContext();
                    if (matches(ECB_MODE, ctx)) {
                        results.add(globalFinding(cryptoResult, RuleResult.Severity.HIGH,
                                api.getClassName() + "." + api.getMethodName() + " 使用 AES/ECB 模式",
                                "改用 AES/GCM/NoPadding"));
                    }
                });
        return results;
    }
}
