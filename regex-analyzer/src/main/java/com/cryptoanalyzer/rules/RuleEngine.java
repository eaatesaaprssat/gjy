package com.cryptoanalyzer.rules;

import com.cryptoanalyzer.analyzer.model.CryptoAlgorithm;
import com.cryptoanalyzer.analyzer.model.CryptoResult;
import com.cryptoanalyzer.analyzer.model.RiskFinding;
import com.cryptoanalyzer.model.CodeMatch;
import com.cryptoanalyzer.model.FileScanResult;
import com.cryptoanalyzer.model.MatchCategory;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * 规则引擎。
 * <p>
 * 遍历 Scanner 层产出的文件匹配结果，并对 Analyzer 层 CryptoResult 做全局规则检查，
 * 汇总所有 {@link RuleResult}。
 * </p>
 */
public class RuleEngine {

    private static final Logger log = LoggerFactory.getLogger(RuleEngine.class);

    private final RuleRegistry registry;

    public RuleEngine() {
        this(new RuleRegistry());
    }

    public RuleEngine(RuleRegistry registry) {
        this.registry = registry;
    }

    /**
     * 对 CryptoResult 执行全部规则检查。
     *
     * @param cryptoResult Analyzer 层分析结果
     * @return 所有规则的检查结果（含 INFO 级别）
     */
    public List<RuleResult> execute(CryptoResult cryptoResult) {
        Set<RuleResult> allResults = new LinkedHashSet<>();
        List<Rule> rules = registry.getRules();

        log.info("开始执行 {} 条规则", rules.size());

        // 1. 基于 Scanner 层 CodeMatch 的逐条检查
        for (FileScanResult fileResult : cryptoResult.getScanResult().getMatchedFileResults()) {
            for (Rule rule : rules) {
                if (!rule.appliesTo(fileResult)) {
                    continue;
                }
                for (CodeMatch match : fileResult.getMatches()) {
                    addResult(allResults, rule, fileResult, match);
                }
            }
        }

        // 2. 基于 Analyzer 层 CryptoResult 的全局检查
        for (Rule rule : rules) {
            try {
                allResults.addAll(rule.evaluateCrypto(cryptoResult));
            } catch (Exception e) {
                log.warn("规则 {} CryptoResult 检查异常: {}", rule.getId(), e.getMessage());
            }
        }

        // 3. 将 RiskDetector 发现的风险映射为规则结果
        allResults.addAll(mapRisksToRuleResults(cryptoResult));

        // 4. 规则汇总回调
        for (Rule rule : rules) {
            rule.onAnalysisComplete(cryptoResult);
        }

        List<RuleResult> sorted = new ArrayList<>(allResults);
        sorted.sort(Comparator.comparing((RuleResult r) -> r.getSeverity().ordinal()).reversed());

        long findings = sorted.stream().filter(RuleResult::isFinding).count();
        log.info("规则执行完成，共 {} 条结果，其中 {} 条需关注", sorted.size(), findings);

        return sorted;
    }

    private void addResult(Set<RuleResult> results, Rule rule,
                           FileScanResult fileResult, CodeMatch match) {
        try {
            RuleResult result = rule.evaluate(fileResult, match);
            if (result != null) {
                results.add(result);
            }
        } catch (Exception e) {
            log.warn("规则 {} 执行异常: {}", rule.getId(), e.getMessage());
        }
    }

    /**
     * 将 RiskDetector 产出的风险项映射为对应算法的 RuleResult。
     */
    private List<RuleResult> mapRisksToRuleResults(CryptoResult cryptoResult) {
        List<RuleResult> mapped = new ArrayList<>();

        for (RiskFinding risk : cryptoResult.getRisks()) {
            String ruleId = mapAlgorithmToRuleId(risk.getRelatedAlgorithm());
            Rule rule = registry.getRuleById(ruleId);
            if (rule == null) {
                continue;
            }

            CodeMatch syntheticMatch = new CodeMatch(
                    risk.getLineNumber(),
                    risk.getCodeSnippet(),
                    risk.getRiskType(),
                    MatchCategory.KEYWORD,
                    risk.getDescription()
            );

            FileScanResult syntheticFile = findFileResult(cryptoResult, risk.getFilePath());
            if (syntheticFile == null) {
                syntheticFile = new FileScanResult(
                        risk.getFilePath(), "java", List.of(syntheticMatch), 0);
            }

            RuleResult.Severity severity = mapRiskLevel(risk.getLevel());
            mapped.add(new RuleResult(
                    rule.getId(), rule.getName(), severity,
                    risk.getDescription(), syntheticFile, syntheticMatch,
                    risk.getRecommendation()
            ));
        }

        return mapped;
    }

    private FileScanResult findFileResult(CryptoResult cryptoResult, java.nio.file.Path path) {
        return cryptoResult.getScanResult().getFileResults().stream()
                .filter(f -> f.getFilePath().equals(path))
                .findFirst()
                .orElse(null);
    }

    private String mapAlgorithmToRuleId(CryptoAlgorithm algorithm) {
        return switch (algorithm) {
            case BCrypt -> "RULE-BCRYPT-001";
            case JWT -> "RULE-JWT-001";
            case AES, DES, DES3 -> "RULE-AES-001";
            case RSA -> "RULE-RSA-001";
            case SM4, SM2, SM3 -> "RULE-SM4-001";
            case MD5, SHA1 -> "RULE-BCRYPT-001";
            default -> null;
        };
    }

    private RuleResult.Severity mapRiskLevel(com.cryptoanalyzer.analyzer.model.RiskLevel level) {
        return switch (level) {
            case CRITICAL -> RuleResult.Severity.CRITICAL;
            case HIGH -> RuleResult.Severity.HIGH;
            case MEDIUM -> RuleResult.Severity.MEDIUM;
            case LOW -> RuleResult.Severity.LOW;
            case INFO -> RuleResult.Severity.INFO;
        };
    }

    /**
     * 仅返回有安全问题的规则结果（severity >= LOW）。
     */
    public List<RuleResult> executeFindingsOnly(CryptoResult cryptoResult) {
        return execute(cryptoResult).stream()
                .filter(RuleResult::isFinding)
                .toList();
    }

    public RuleRegistry getRegistry() {
        return registry;
    }
}
