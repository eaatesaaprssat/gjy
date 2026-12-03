package com.cryptoanalyzer.report;

import com.cryptoanalyzer.analyzer.AnalysisResult;
import com.cryptoanalyzer.analyzer.model.BusinessScenario;
import com.cryptoanalyzer.analyzer.model.CryptoResult;
import com.cryptoanalyzer.analyzer.model.RiskLevel;
import com.cryptoanalyzer.rules.RuleResult;
import com.cryptoanalyzer.util.FileUtils;

import java.time.format.DateTimeFormatter;
import java.util.Comparator;
import java.util.List;
import java.util.Map;

/**
 * 控制台报告生成器。
 */
public class ConsoleReportGenerator implements ReportGenerator {

    private static final int LINE_WIDTH = 72;

    @Override
    public Format getFormat() {
        return Format.CONSOLE;
    }

    @Override
    public String generate(List<AnalysisResult> analysisResults, List<RuleResult> ruleResults) {
        StringBuilder sb = new StringBuilder();
        sb.append("=".repeat(LINE_WIDTH)).append("\n");
        sb.append("  CryptoAnalyzer - 密码安全分析报告\n");
        sb.append("=".repeat(LINE_WIDTH)).append("\n\n");

        for (AnalysisResult ar : analysisResults) {
            if (ar instanceof CryptoResult crypto) {
                appendCryptoResult(sb, crypto);
            }
        }

        appendRuleResults(sb, ruleResults);
        appendSummary(sb, analysisResults, ruleResults);

        sb.append("=".repeat(LINE_WIDTH)).append("\n");
        return sb.toString();
    }

    private void appendCryptoResult(StringBuilder sb, CryptoResult result) {
        var scan = result.getScanResult();
        sb.append(String.format("项目路径:   %s%n", scan.getProjectRoot()));
        sb.append(String.format("扫描耗时:   %s%n", scan.getScanDuration()));
        sb.append(String.format("最高风险:   %s%n", result.getHighestRiskLevel().getDisplayName()));
        sb.append("-".repeat(LINE_WIDTH)).append("\n");

        // Import 分析
        sb.append(String.format("[Import 分析] 共 %d 条%n", result.getImports().size()));
        result.getImports().stream().limit(20).forEach(imp ->
                sb.append(String.format("  L%-4d %s [%s]%n",
                        imp.getLineNumber(), imp.getImportStatement(), imp.getCategory())));
        if (result.getImports().size() > 20) {
            sb.append(String.format("  ... 还有 %d 条%n", result.getImports().size() - 20));
        }
        sb.append("\n");

        // API 分析
        sb.append(String.format("[API 分析] 共 %d 条%n", result.getApiUsages().size()));
        result.getApiUsages().stream().limit(15).forEach(api ->
                sb.append(String.format("  %s.%s L%d -> %s (%s)%n",
                        api.getClassName(), api.getMethodName(), api.getLineNumber(),
                        api.getApiName(), api.getAlgorithm().getDisplayName())));
        sb.append("\n");

        // 注解分析
        sb.append(String.format("[注解分析] 共 %d 条%n", result.getAnnotations().size()));
        result.getAnnotations().stream().limit(10).forEach(ann ->
                sb.append(String.format("  L%-4d @%-20s %s [%s]%n",
                        ann.getLineNumber(), ann.getAnnotationName(),
                        ann.getTargetElement(), ann.getFramework())));
        sb.append("\n");

        // 调用链分析
        sb.append(String.format("[调用链分析] 共 %d 条%n", result.getCallChains().size()));
        for (var chain : result.getCallChains()) {
            sb.append(String.format("  [%s] %s%n",
                    chain.getScenario().getDisplayName(), chain.getChainDescription()));
            sb.append(String.format("         Crypto API: %s | 风险: %s%n",
                    chain.getCryptoApiInvolved(), chain.getRiskLevel().getDisplayName()));
        }
        sb.append("\n");

        // 业务场景统计
        if (!result.getScenarioStats().isEmpty()) {
            sb.append("[业务场景统计]\n");
            result.getScenarioStats().forEach((scenario, count) ->
                    sb.append(String.format("  %-12s : %d%n", scenario.getDisplayName(), count)));
            sb.append("\n");
        }

        // 风险检测
        sb.append(String.format("[风险检测] 共 %d 条%n", result.getRisks().size()));
        result.getRisks().stream()
                .sorted(Comparator.comparing(r -> -r.getLevel().getWeight()))
                .forEach(risk -> {
                    String relPath = FileUtils.toRelativePath(
                            scan.getProjectRoot(), risk.getFilePath());
                    sb.append(String.format("  [%s] %s L%d%n",
                            risk.getLevel().getDisplayName(), relPath, risk.getLineNumber()));
                    sb.append(String.format("         %s%n", risk.getDescription()));
                    sb.append(String.format("         建议: %s%n", risk.getRecommendation()));
                });
        sb.append("\n");
    }

    private void appendRuleResults(StringBuilder sb, List<RuleResult> ruleResults) {
        sb.append("-".repeat(LINE_WIDTH)).append("\n");
        sb.append(String.format("[规则检查结果] 共 %d 条（需关注: %d）%n",
                ruleResults.size(),
                ruleResults.stream().filter(RuleResult::isFinding).count()));

        ruleResults.stream()
                .filter(RuleResult::isFinding)
                .sorted(Comparator.comparing(r -> -r.getSeverity().ordinal()))
                .forEach(r -> {
                    sb.append(String.format("  [%s][%s] %s%n",
                            r.getSeverity(), r.getRuleName(), r.getMessage()));
                    if (!r.getRecommendation().isEmpty()) {
                        sb.append(String.format("         建议: %s%n", r.getRecommendation()));
                    }
                });
        sb.append("\n");
    }

    private void appendSummary(StringBuilder sb, List<AnalysisResult> analysisResults,
                               List<RuleResult> ruleResults) {
        sb.append("[汇总]\n");
        long criticalRules = ruleResults.stream()
                .filter(r -> r.getSeverity() == RuleResult.Severity.CRITICAL).count();
        long highRules = ruleResults.stream()
                .filter(r -> r.getSeverity() == RuleResult.Severity.HIGH).count();

        for (AnalysisResult ar : analysisResults) {
            if (ar instanceof CryptoResult crypto) {
                Map<RiskLevel, Long> riskCounts = crypto.getRiskCountByLevel();
                sb.append(String.format("  分析发现总数:     %d%n", crypto.getTotalFindingCount()));
                sb.append(String.format("  风险检测:         %d%n", crypto.getRisks().size()));
                sb.append(String.format("  调用链:           %d%n", crypto.getCallChains().size()));
                riskCounts.forEach((level, count) ->
                        sb.append(String.format("    %-6s: %d%n", level.getDisplayName(), count)));
            }
        }
        sb.append(String.format("  规则 CRITICAL:    %d%n", criticalRules));
        sb.append(String.format("  规则 HIGH:        %d%n", highRules));
    }
}
