package com.cryptoanalyzer.report;

import com.cryptoanalyzer.analyzer.AnalysisResult;
import com.cryptoanalyzer.analyzer.model.CryptoResult;
import com.cryptoanalyzer.rules.RuleResult;
import com.cryptoanalyzer.util.FileUtils;

import java.util.List;

/**
 * JSON 格式报告生成器。
 */
public class JsonReportGenerator implements ReportGenerator {

    @Override
    public Format getFormat() {
        return Format.JSON;
    }

    @Override
    public String generate(List<AnalysisResult> analysisResults, List<RuleResult> ruleResults) {
        StringBuilder sb = new StringBuilder();
        sb.append("{\n");

        sb.append("  \"reportVersion\": \"1.0\",\n");
        sb.append("  \"analysis\": [\n");

        for (int i = 0; i < analysisResults.size(); i++) {
            if (analysisResults.get(i) instanceof CryptoResult crypto) {
                appendCryptoJson(sb, crypto);
            }
            if (i < analysisResults.size() - 1) {
                sb.append(",");
            }
            sb.append("\n");
        }
        sb.append("  ],\n");

        sb.append("  \"ruleResults\": [\n");
        for (int i = 0; i < ruleResults.size(); i++) {
            RuleResult r = ruleResults.get(i);
            sb.append("    {\n");
            sb.append("      \"ruleId\": \"").append(escape(r.getRuleId())).append("\",\n");
            sb.append("      \"ruleName\": \"").append(escape(r.getRuleName())).append("\",\n");
            sb.append("      \"severity\": \"").append(r.getSeverity()).append("\",\n");
            sb.append("      \"message\": \"").append(escape(r.getMessage())).append("\",\n");
            sb.append("      \"recommendation\": \"").append(escape(r.getRecommendation())).append("\",\n");
            sb.append("      \"file\": \"").append(escape(r.getFileResult().getFilePath().toString())).append("\",\n");
            sb.append("      \"line\": ").append(r.getCodeMatch().getLineNumber()).append("\n");
            sb.append("    }");
            if (i < ruleResults.size() - 1) sb.append(",");
            sb.append("\n");
        }
        sb.append("  ]\n");
        sb.append("}\n");
        return sb.toString();
    }

    private void appendCryptoJson(StringBuilder sb, CryptoResult result) {
        var scan = result.getScanResult();
        sb.append("    {\n");
        sb.append("      \"projectRoot\": \"").append(escape(scan.getProjectRoot().toString())).append("\",\n");
        sb.append("      \"highestRisk\": \"").append(result.getHighestRiskLevel()).append("\",\n");
        sb.append("      \"totalFindings\": ").append(result.getTotalFindingCount()).append(",\n");

        sb.append("      \"imports\": [");
        appendImportArray(sb, result);
        sb.append("],\n");

        sb.append("      \"apiUsages\": [");
        appendApiArray(sb, result);
        sb.append("],\n");

        sb.append("      \"callChains\": [");
        appendChainArray(sb, result);
        sb.append("],\n");

        sb.append("      \"risks\": [");
        appendRiskArray(sb, result, scan.getProjectRoot());
        sb.append("]\n");

        sb.append("    }");
    }

    private void appendImportArray(StringBuilder sb, CryptoResult result) {
        var imports = result.getImports();
        for (int i = 0; i < imports.size(); i++) {
            var imp = imports.get(i);
            sb.append("{\"line\":").append(imp.getLineNumber())
                    .append(",\"import\":\"").append(escape(imp.getImportStatement()))
                    .append("\",\"category\":\"").append(escape(imp.getCategory())).append("\"}");
            if (i < imports.size() - 1) sb.append(",");
        }
    }

    private void appendApiArray(StringBuilder sb, CryptoResult result) {
        var apis = result.getApiUsages();
        for (int i = 0; i < apis.size(); i++) {
            var api = apis.get(i);
            sb.append("{\"class\":\"").append(escape(api.getClassName()))
                    .append("\",\"method\":\"").append(escape(api.getMethodName()))
                    .append("\",\"api\":\"").append(escape(api.getApiName()))
                    .append("\",\"algorithm\":\"").append(api.getAlgorithm()).append("\"}");
            if (i < apis.size() - 1) sb.append(",");
        }
    }

    private void appendChainArray(StringBuilder sb, CryptoResult result) {
        var chains = result.getCallChains();
        for (int i = 0; i < chains.size(); i++) {
            var chain = chains.get(i);
            sb.append("{\"scenario\":\"").append(chain.getScenario())
                    .append("\",\"chain\":\"").append(escape(chain.getChainDescription()))
                    .append("\",\"cryptoApi\":\"").append(escape(chain.getCryptoApiInvolved()))
                    .append("\",\"risk\":\"").append(chain.getRiskLevel()).append("\"}");
            if (i < chains.size() - 1) sb.append(",");
        }
    }

    private void appendRiskArray(StringBuilder sb, CryptoResult result, java.nio.file.Path root) {
        var risks = result.getRisks();
        for (int i = 0; i < risks.size(); i++) {
            var risk = risks.get(i);
            sb.append("{\"level\":\"").append(risk.getLevel())
                    .append("\",\"type\":\"").append(escape(risk.getRiskType()))
                    .append("\",\"file\":\"").append(escape(FileUtils.toRelativePath(root, risk.getFilePath())))
                    .append("\",\"line\":").append(risk.getLineNumber())
                    .append(",\"recommendation\":\"").append(escape(risk.getRecommendation())).append("\"}");
            if (i < risks.size() - 1) sb.append(",");
        }
    }

    private String escape(String text) {
        if (text == null) return "";
        return text.replace("\\", "\\\\")
                .replace("\"", "\\\"")
                .replace("\n", "\\n")
                .replace("\r", "");
    }
}
