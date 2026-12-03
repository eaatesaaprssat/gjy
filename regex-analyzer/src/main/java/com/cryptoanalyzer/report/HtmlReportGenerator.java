package com.cryptoanalyzer.report;

import com.cryptoanalyzer.analyzer.AnalysisResult;
import com.cryptoanalyzer.analyzer.model.CryptoResult;
import com.cryptoanalyzer.rules.RuleResult;
import com.cryptoanalyzer.util.FileUtils;

import java.util.Comparator;
import java.util.List;

/**
 * HTML 格式报告生成器。
 */
public class HtmlReportGenerator implements ReportGenerator {

    @Override
    public Format getFormat() {
        return Format.HTML;
    }

    @Override
    public String generate(List<AnalysisResult> analysisResults, List<RuleResult> ruleResults) {
        StringBuilder sb = new StringBuilder();
        sb.append("<!DOCTYPE html>\n<html lang=\"zh-CN\">\n<head>\n");
        sb.append("<meta charset=\"UTF-8\">\n");
        sb.append("<title>CryptoAnalyzer 密码安全分析报告</title>\n");
        sb.append("<style>\n");
        sb.append(getStyles());
        sb.append("</style>\n</head>\n<body>\n");
        sb.append("<div class=\"container\">\n");
        sb.append("<h1>CryptoAnalyzer 密码安全分析报告</h1>\n");

        for (AnalysisResult ar : analysisResults) {
            if (ar instanceof CryptoResult crypto) {
                appendCryptoHtml(sb, crypto);
            }
        }

        appendRuleHtml(sb, ruleResults);
        appendSummaryHtml(sb, analysisResults, ruleResults);

        sb.append("</div>\n</body>\n</html>\n");
        return sb.toString();
    }

    private String getStyles() {
        return """
                body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
                       margin: 0; padding: 20px; background: #f5f5f5; color: #333; }
                .container { max-width: 1100px; margin: 0 auto; background: #fff;
                              padding: 30px; border-radius: 8px; box-shadow: 0 2px 8px rgba(0,0,0,.1); }
                h1 { color: #1a1a2e; border-bottom: 3px solid #e94560; padding-bottom: 10px; }
                h2 { color: #16213e; margin-top: 30px; }
                table { width: 100%; border-collapse: collapse; margin: 10px 0 20px; }
                th, td { border: 1px solid #ddd; padding: 8px 12px; text-align: left; }
                th { background: #16213e; color: #fff; }
                tr:nth-child(even) { background: #f9f9f9; }
                .badge { display: inline-block; padding: 2px 8px; border-radius: 4px;
                         font-size: 12px; font-weight: bold; color: #fff; }
                .CRITICAL { background: #c0392b; }
                .HIGH { background: #e74c3c; }
                .MEDIUM { background: #f39c12; }
                .LOW { background: #3498db; }
                .INFO { background: #95a5a6; }
                .chain-card { background: #f0f4f8; border-left: 4px solid #3498db;
                              padding: 12px 16px; margin: 8px 0; border-radius: 0 4px 4px 0; }
                .summary { background: #eafaf1; padding: 16px; border-radius: 4px; margin-top: 20px; }
                code { background: #eee; padding: 2px 6px; border-radius: 3px; font-size: 13px; }
                """;
    }

    private void appendCryptoHtml(StringBuilder sb, CryptoResult result) {
        var scan = result.getScanResult();

        sb.append("<h2>项目概览</h2>\n<table>\n");
        sb.append(row("项目路径", scan.getProjectRoot().toString()));
        sb.append(row("扫描耗时", scan.getScanDuration().toString()));
        sb.append(row("最高风险", badge(result.getHighestRiskLevel().name(),
                result.getHighestRiskLevel().getDisplayName())));
        sb.append(row("扫描/命中文件", scan.getTotalFileCount() + " / " + scan.getMatchedFileCount()));
        sb.append("</table>\n");

        appendTableSection(sb, "Import 分析", result.getImports().size(),
                new String[]{"行号", "Import", "分类"},
                result.getImports().stream()
                        .map(i -> new String[]{String.valueOf(i.getLineNumber()),
                                i.getImportStatement(), i.getCategory()})
                        .toList());

        appendTableSection(sb, "API 分析", result.getApiUsages().size(),
                new String[]{"类", "方法", "行号", "API", "算法"},
                result.getApiUsages().stream()
                        .map(a -> new String[]{a.getClassName(), a.getMethodName(),
                                String.valueOf(a.getLineNumber()), a.getApiName(),
                                a.getAlgorithm().getDisplayName()})
                        .toList());

        appendTableSection(sb, "注解分析", result.getAnnotations().size(),
                new String[]{"行号", "注解", "目标", "框架"},
                result.getAnnotations().stream()
                        .map(a -> new String[]{String.valueOf(a.getLineNumber()),
                                "@" + a.getAnnotationName(), a.getTargetElement(), a.getFramework()})
                        .toList());

        sb.append("<h2>调用链分析 (").append(result.getCallChains().size()).append(")</h2>\n");
        for (var chain : result.getCallChains()) {
            sb.append("<div class=\"chain-card\">\n");
            sb.append("<strong>").append(chain.getScenario().getDisplayName()).append("</strong><br>\n");
            sb.append("调用链: <code>").append(esc(chain.getChainDescription())).append("</code><br>\n");
            sb.append("Crypto API: ").append(esc(chain.getCryptoApiInvolved())).append("<br>\n");
            sb.append("风险: ").append(badge(chain.getRiskLevel().name(),
                    chain.getRiskLevel().getDisplayName())).append("\n");
            sb.append("</div>\n");
        }

        sb.append("<h2>风险检测 (").append(result.getRisks().size()).append(")</h2>\n<table>\n");
        sb.append("<tr><th>等级</th><th>类型</th><th>文件</th><th>行号</th><th>建议</th></tr>\n");
        result.getRisks().stream()
                .sorted(Comparator.comparing(r -> -r.getLevel().getWeight()))
                .forEach(risk -> {
                    String rel = FileUtils.toRelativePath(scan.getProjectRoot(), risk.getFilePath());
                    sb.append("<tr><td>").append(badge(risk.getLevel().name(),
                                    risk.getLevel().getDisplayName()))
                            .append("</td><td>").append(esc(risk.getRiskType()))
                            .append("</td><td><code>").append(esc(rel))
                            .append("</code></td><td>").append(risk.getLineNumber())
                            .append("</td><td>").append(esc(risk.getRecommendation()))
                            .append("</td></tr>\n");
                });
        sb.append("</table>\n");
    }

    private void appendTableSection(StringBuilder sb, String title, int count,
                                    String[] headers, List<String[]> rows) {
        sb.append("<h2>").append(title).append(" (").append(count).append(")</h2>\n");
        if (rows.isEmpty()) {
            sb.append("<p><em>无</em></p>\n");
            return;
        }
        sb.append("<table>\n<tr>");
        for (String h : headers) {
            sb.append("<th>").append(h).append("</th>");
        }
        sb.append("</tr>\n");
        for (String[] row : rows) {
            sb.append("<tr>");
            for (String cell : row) {
                sb.append("<td>").append(esc(cell)).append("</td>");
            }
            sb.append("</tr>\n");
        }
        sb.append("</table>\n");
    }

    private void appendRuleHtml(StringBuilder sb, List<RuleResult> ruleResults) {
        List<RuleResult> findings = ruleResults.stream()
                .filter(RuleResult::isFinding)
                .sorted(Comparator.comparing(r -> -r.getSeverity().ordinal()))
                .toList();

        sb.append("<h2>规则检查结果 (").append(findings.size()).append(" 条需关注)</h2>\n");
        if (findings.isEmpty()) {
            sb.append("<p><em>所有规则检查通过</em></p>\n");
            return;
        }
        sb.append("<table>\n<tr><th>严重度</th><th>规则</th><th>消息</th><th>建议</th></tr>\n");
        findings.forEach(r -> sb.append("<tr><td>")
                .append(badge(r.getSeverity().name(), r.getSeverity().name()))
                .append("</td><td>").append(esc(r.getRuleName()))
                .append("</td><td>").append(esc(r.getMessage()))
                .append("</td><td>").append(esc(r.getRecommendation()))
                .append("</td></tr>\n"));
        sb.append("</table>\n");
    }

    private void appendSummaryHtml(StringBuilder sb, List<AnalysisResult> analysisResults,
                                   List<RuleResult> ruleResults) {
        sb.append("<div class=\"summary\"><h2>汇总</h2><ul>\n");
        for (AnalysisResult ar : analysisResults) {
            if (ar instanceof CryptoResult crypto) {
                sb.append("<li>分析发现总数: <strong>").append(crypto.getTotalFindingCount()).append("</strong></li>\n");
                sb.append("<li>风险检测: <strong>").append(crypto.getRisks().size()).append("</strong></li>\n");
                sb.append("<li>调用链: <strong>").append(crypto.getCallChains().size()).append("</strong></li>\n");
            }
        }
        long critical = ruleResults.stream().filter(r -> r.getSeverity() == RuleResult.Severity.CRITICAL).count();
        long high = ruleResults.stream().filter(r -> r.getSeverity() == RuleResult.Severity.HIGH).count();
        sb.append("<li>规则 CRITICAL: <strong>").append(critical).append("</strong></li>\n");
        sb.append("<li>规则 HIGH: <strong>").append(high).append("</strong></li>\n");
        sb.append("</ul></div>\n");
    }

    private String row(String label, String value) {
        return "<tr><th>" + label + "</th><td>" + value + "</td></tr>\n";
    }

    private String badge(String cssClass, String text) {
        return "<span class=\"badge " + cssClass + "\">" + esc(text) + "</span>";
    }

    private String esc(String text) {
        if (text == null) return "";
        return text.replace("&", "&amp;").replace("<", "&lt;")
                .replace(">", "&gt;").replace("\"", "&quot;");
    }
}
