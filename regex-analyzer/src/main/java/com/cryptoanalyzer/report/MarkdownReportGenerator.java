package com.cryptoanalyzer.report;

import com.cryptoanalyzer.analyzer.AnalysisResult;
import com.cryptoanalyzer.analyzer.model.CryptoResult;
import com.cryptoanalyzer.rules.RuleResult;
import com.cryptoanalyzer.util.FileUtils;

import java.util.Comparator;
import java.util.List;

/**
 * Markdown 格式报告生成器。
 */
public class MarkdownReportGenerator implements ReportGenerator {

    @Override
    public Format getFormat() {
        return Format.MARKDOWN;
    }

    @Override
    public String generate(List<AnalysisResult> analysisResults, List<RuleResult> ruleResults) {
        StringBuilder sb = new StringBuilder();
        sb.append("# CryptoAnalyzer 密码安全分析报告\n\n");

        for (AnalysisResult ar : analysisResults) {
            if (ar instanceof CryptoResult crypto) {
                appendCryptoSection(sb, crypto);
            }
        }

        appendRuleSection(sb, ruleResults);
        appendMatchRuleHint(sb, ruleResults);
        appendSummarySection(sb, analysisResults, ruleResults);
        return sb.toString();
    }

    private void appendCryptoSection(StringBuilder sb, CryptoResult result) {
        var scan = result.getScanResult();
        sb.append("## 项目概览\n\n");
        sb.append("| 项目 | 值 |\n|------|----|\n");
        sb.append("| 路径 | `").append(scan.getProjectRoot()).append("` |\n");
        sb.append("| 扫描耗时 | ").append(scan.getScanDuration()).append(" |\n");
        sb.append("| 最高风险 | **").append(result.getHighestRiskLevel().getDisplayName()).append("** |\n");
        sb.append("| 扫描文件 | ").append(scan.getTotalFileCount()).append(" |\n");
        sb.append("| 命中文件 | ").append(scan.getMatchedFileCount()).append(" |\n\n");

        sb.append("## Import 分析 (").append(result.getImports().size()).append(")\n\n");
        if (result.getImports().isEmpty()) {
            sb.append("_无_\n\n");
        } else {
            sb.append("| 行号 | Import | 分类 |\n|------|--------|------|\n");
            result.getImports().forEach(imp ->
                    sb.append("| ").append(imp.getLineNumber())
                            .append(" | `").append(escapeMd(imp.getImportStatement()))
                            .append("` | ").append(imp.getCategory()).append(" |\n"));
            sb.append("\n");
        }

        sb.append("## API 分析 (").append(result.getApiUsages().size()).append(")\n\n");
        if (result.getApiUsages().isEmpty()) {
            sb.append("_无_\n\n");
        } else {
            sb.append("| 类 | 方法 | 行号 | API | 算法 |\n|----|------|------|-----|------|\n");
            result.getApiUsages().forEach(api ->
                    sb.append("| ").append(api.getClassName())
                            .append(" | ").append(api.getMethodName())
                            .append(" | ").append(api.getLineNumber())
                            .append(" | ").append(escapeMd(api.getApiName()))
                            .append(" | ").append(api.getAlgorithm().getDisplayName()).append(" |\n"));
            sb.append("\n");
        }

        sb.append("## 注解分析 (").append(result.getAnnotations().size()).append(")\n\n");
        if (result.getAnnotations().isEmpty()) {
            sb.append("_无_\n\n");
        } else {
            sb.append("| 行号 | 注解 | 目标 | 框架 |\n|------|------|------|------|\n");
            result.getAnnotations().forEach(ann ->
                    sb.append("| ").append(ann.getLineNumber())
                            .append(" | `@").append(ann.getAnnotationName()).append("`")
                            .append(" | ").append(escapeMd(ann.getTargetElement()))
                            .append(" | ").append(ann.getFramework()).append(" |\n"));
            sb.append("\n");
        }

        sb.append("## 调用链分析 (").append(result.getCallChains().size()).append(")\n\n");
        if (result.getCallChains().isEmpty()) {
            sb.append("_无_\n\n");
        } else {
            for (var chain : result.getCallChains()) {
                sb.append("### ").append(chain.getScenario().getDisplayName()).append("\n\n");
                sb.append("- **调用链**: `").append(chain.getChainDescription()).append("`\n");
                sb.append("- **Crypto API**: ").append(chain.getCryptoApiInvolved()).append("\n");
                sb.append("- **风险**: ").append(chain.getRiskLevel().getDisplayName()).append("\n");
                sb.append("- **说明**: ").append(chain.getDescription()).append("\n\n");
            }
        }

        sb.append("## 风险检测 (").append(result.getRisks().size()).append(")\n\n");
        if (result.getRisks().isEmpty()) {
            sb.append("_无_\n\n");
        } else {
            result.getRisks().stream()
                    .sorted(Comparator.comparing(r -> -r.getLevel().getWeight()))
                    .forEach(risk -> {
                        String rel = FileUtils.toRelativePath(scan.getProjectRoot(), risk.getFilePath());
                        sb.append("### [").append(risk.getLevel().getDisplayName()).append("] ")
                                .append(risk.getRiskType()).append("\n\n");
                        sb.append("- **文件**: `").append(rel).append(":").append(risk.getLineNumber()).append("`\n");
                        sb.append("- **描述**: ").append(risk.getDescription()).append("\n");
                        sb.append("- **建议**: ").append(risk.getRecommendation()).append("\n\n");
                    });
        }
    }

    private void appendRuleSection(StringBuilder sb, List<RuleResult> ruleResults) {
        long findings = ruleResults.stream().filter(RuleResult::isFinding).count();
        sb.append("## 规则检查结果 (").append(findings).append(" 条需关注)\n\n");

        List<RuleResult> findingList = ruleResults.stream()
                .filter(RuleResult::isFinding)
                .sorted(Comparator.comparing(r -> -r.getSeverity().ordinal()))
                .toList();

        if (findingList.isEmpty()) {
            sb.append("_所有规则检查通过_\n\n");
            return;
        }

        sb.append("| 严重度 | 规则 | 消息 | 建议 |\n|--------|------|------|------|\n");
        findingList.forEach(r ->
                sb.append("| **").append(r.getSeverity())
                        .append("** | ").append(r.getRuleName())
                        .append(" | ").append(escapeMd(r.getMessage()))
                        .append(" | ").append(escapeMd(r.getRecommendation())).append(" |\n"));
        sb.append("\n");
    }

    private void appendSummarySection(StringBuilder sb, List<AnalysisResult> analysisResults,
                                      List<RuleResult> ruleResults) {
        sb.append("## 汇总\n\n");
        for (AnalysisResult ar : analysisResults) {
            if (ar instanceof CryptoResult crypto) {
                sb.append("- 分析发现总数: **").append(crypto.getTotalFindingCount()).append("**\n");
                sb.append("- 风险检测: **").append(crypto.getRisks().size()).append("**\n");
                sb.append("- 调用链: **").append(crypto.getCallChains().size()).append("**\n");
                crypto.getRiskCountByLevel().forEach((level, count) ->
                        sb.append("  - ").append(level.getDisplayName()).append(": ").append(count).append("\n"));
            }
        }
        long critical = ruleResults.stream().filter(r -> r.getSeverity() == RuleResult.Severity.CRITICAL).count();
        long high = ruleResults.stream().filter(r -> r.getSeverity() == RuleResult.Severity.HIGH).count();
        sb.append("- 规则 CRITICAL: **").append(critical).append("**\n");
        sb.append("- 规则 HIGH: **").append(high).append("**\n");
    }

    private void appendMatchRuleHint(StringBuilder sb, List<RuleResult> ruleResults) {
        boolean hasMatchRule = ruleResults.stream().anyMatch(r ->
                r.getMessage() != null && (r.getMessage().contains("[FAIL/") || r.getMessage().contains("[UNKNOWN/")));
        if (!hasMatchRule) {
            return;
        }
        sb.append("## 规则测评说明\n\n");
        sb.append("本次分析以数据库匹配规则为准：先执行 DENY、弱算法、硬编码密钥、弱随机等重要规则。");
        sb.append("静态无法确认 IV 唯一性、密钥来源或完整性保护时判定为 UNKNOWN，不视为通过。\n\n");
    }

    private String escapeMd(String text) {
        if (text == null) return "";
        return text.replace("|", "\\|").replace("\n", " ");
    }
}
