package com.cryptoanalyzer.rules;

import com.cryptoanalyzer.analyzer.model.CryptoAlgorithm;
import com.cryptoanalyzer.analyzer.model.CryptoResult;
import com.cryptoanalyzer.model.CodeMatch;
import com.cryptoanalyzer.model.FileScanResult;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * SM4 国密对称加密规则。
 * <p>
 * 检测 SM4 算法的使用情况，识别 ECB 模式、硬编码密钥等不符合国密应用要求的问题。
 * </p>
 */
public class SM4Rule extends AbstractRule {

    private static final Pattern SM4_USAGE = Pattern.compile(
            "(?i)\\bSM4\\b|SmUtil\\.sm4|SM4Engine|SM4Util|cn\\.hutool\\.crypto\\.sm\\.SM4");
    private static final Pattern SM4_ECB = Pattern.compile("(?i)SM4/ECB|sm4.*ecb");
    private static final Pattern SM4_CBC_GCM = Pattern.compile("(?i)SM4/CBC|SM4/GCM|sm4.*cbc|sm4.*gcm");
    private static final Pattern HARDCODED_SM4_KEY = Pattern.compile(
            "(?i)(sm4[Kk]ey|sm4Key|SM4_KEY)\\s*[=:]\\s*[\"'][^\"']{4,}[\"']");

    @Override
    public String getId() {
        return "RULE-SM4-001";
    }

    @Override
    public String getName() {
        return "SM4 国密加密规则";
    }

    @Override
    public String getDescription() {
        return "检测 SM4 国密对称加密使用，识别 ECB 模式和硬编码密钥风险";
    }

    @Override
    public int getPriority() {
        return 30;
    }

    @Override
    public boolean appliesTo(FileScanResult fileResult) {
        return fileResult.getMatches().stream()
                .anyMatch(m -> matches(SM4_USAGE, fullContext(fileResult, m)));
    }

    @Override
    public RuleResult evaluate(FileScanResult fileResult, CodeMatch codeMatch) {
        String context = fullContext(fileResult, codeMatch);

        if (!matches(SM4_USAGE, context)) {
            return info(fileResult, codeMatch, "非 SM4 相关代码，跳过");
        }

        if (matches(SM4_ECB, context)) {
            return finding(fileResult, codeMatch, RuleResult.Severity.HIGH,
                    "SM4 使用了 ECB 模式，不符合国密应用安全要求",
                    "改用 SM4/CBC/PKCS5Padding 或 SM4/GCM/NoPadding");
        }

        if (matches(HARDCODED_SM4_KEY, context)) {
            return finding(fileResult, codeMatch, RuleResult.Severity.CRITICAL,
                    "SM4 密钥硬编码在源码中",
                    "SM4 密钥应通过密钥管理系统或 HSM 注入，禁止明文存储");
        }

        if (matches(SM4_CBC_GCM, context)) {
            return info(fileResult, codeMatch,
                    "SM4 使用 CBC/GCM 模式，请确认 IV 随机生成且密钥长度符合 GM/T 0002 标准");
        }

        return finding(fileResult, codeMatch, RuleResult.Severity.MEDIUM,
                "检测到 SM4 国密算法使用，请确认加密模式、密钥管理和合规性",
                "遵循 GM/T 0028 密码模块安全技术要求，SM4 密钥长度固定 128 位");
    }

    @Override
    public List<RuleResult> evaluateCrypto(CryptoResult cryptoResult) {
        List<RuleResult> results = new ArrayList<>();
        cryptoResult.getApiUsages().stream()
                .filter(a -> a.getAlgorithm() == CryptoAlgorithm.SM4)
                .forEach(api -> results.add(globalFinding(cryptoResult, RuleResult.Severity.INFO,
                        "SM4 国密 API: " + api.getClassName() + "." + api.getMethodName(),
                        "确认使用 SM4/CBC 或 SM4/GCM 模式且密钥通过 KMS 注入")));
        return results;
    }
}
