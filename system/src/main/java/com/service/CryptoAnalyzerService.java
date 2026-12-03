package com.service;

import com.cryptoanalyzer.analyzer.model.CryptoResult;
import com.cryptoanalyzer.analyzer.model.RiskFinding;
import com.cryptoanalyzer.analyzer.model.RiskLevel;
import com.cryptoanalyzer.config.ScannerConfig;
import com.cryptoanalyzer.model.FileScanResult;
import com.cryptoanalyzer.model.ProjectScanResult;
import com.cryptoanalyzer.pipeline.AnalysisPipeline;
import com.cryptoanalyzer.pipeline.PipelineResult;
import com.cryptoanalyzer.report.ReportGenerator;
import com.cryptoanalyzer.rules.RuleResult;
import com.cryptoanalyzer.rules.match.EvalVerdict;
import com.cryptoanalyzer.rules.match.MatchEvalResult;
import com.cryptoanalyzer.rules.match.MatchRuleDef;
import com.cryptoanalyzer.util.SourceFileType;
import com.entity.EvalMatchRule;
import com.entity.RiskAlarm;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

@Service
public class CryptoAnalyzerService {
    private static final Logger log = LoggerFactory.getLogger(CryptoAnalyzerService.class);

    @Autowired
    private StandardRuleService standardRuleService;

    public PipelineResult analyze(Path codeDir) {
        return analyze(codeDir, null);
    }

    /** Runs the regex supplement only for the extensions selected by language routing. */
    public PipelineResult analyze(Path codeDir, List<String> includedExtensions) {
        List<MatchRuleDef> matchRules = loadMatchRulesSafely();
        ScannerConfig.Builder configBuilder = ScannerConfig.builder()
                .addExcludedDirectory(".crypto-sast-reports");
        if (includedExtensions != null && !includedExtensions.isEmpty()) {
            configBuilder.includedExtensions(includedExtensions);
        }
        log.info("调用 regex-analyzer 正则补充检测目录：{}，扩展名：{}，注入匹配规则 {} 条",
                codeDir, includedExtensions, matchRules.size());
        AnalysisPipeline pipeline = AnalysisPipeline.builder()
                .scannerConfig(configBuilder.build())
                .reportFormat(ReportGenerator.Format.MARKDOWN)
                .matchRules(matchRules)
                .importantRulesFirst(true)
                .build();
        return pipeline.run(codeDir);
    }

    private List<MatchRuleDef> loadMatchRulesSafely() {
        try {
            List<EvalMatchRule> dbRules = standardRuleService.getEnabledMatchRules();
            return standardRuleService.toMatchRuleDefs(dbRules);
        } catch (Exception e) {
            log.warn("未能从数据库加载匹配规则，将回退内置规则：{}", e.getMessage());
            return List.of();
        }
    }

    /**
     * 从扫描结果中提取语言分布统计，供前端展示 Java / C/C++ / Python 检测概况。
     */
    public Map<String, Object> buildScanSummary(PipelineResult pipelineResult) {
        Map<String, Object> summary = new HashMap<>();
        summary.put("totalFiles", 0);
        summary.put("javaFiles", 0);
        summary.put("cppFiles", 0);
        summary.put("pythonFiles", 0);
        summary.put("configFiles", 0);
        summary.put("matchedFiles", 0);
        summary.put("languages", "");

        if (pipelineResult == null || pipelineResult.getScanResult() == null) {
            return summary;
        }

        ProjectScanResult scan = pipelineResult.getScanResult();
        int javaCount = 0;
        int cppCount = 0;
        int pythonCount = 0;
        int configCount = 0;
        Set<String> languages = new HashSet<>();

        for (FileScanResult file : scan.getFileResults()) {
            String ext = file.getFileExtension();
            if (SourceFileType.isJava(ext)) {
                javaCount++;
                languages.add("Java");
            } else if (SourceFileType.isCpp(ext)) {
                cppCount++;
                languages.add("C/C++");
            } else if (SourceFileType.isPython(ext)) {
                pythonCount++;
                languages.add("Python");
            } else if (isConfigExtension(ext)) {
                configCount++;
                languages.add("配置");
            }
        }

        summary.put("totalFiles", scan.getTotalFileCount());
        summary.put("javaFiles", javaCount);
        summary.put("cppFiles", cppCount);
        summary.put("pythonFiles", pythonCount);
        summary.put("configFiles", configCount);
        summary.put("matchedFiles", scan.getMatchedFileCount());
        summary.put("languages", String.join(",", languages));

        CryptoResult crypto = pipelineResult.getCryptoResult();
        if (crypto != null) {
            summary.put("riskCount", crypto.getRisks() != null ? crypto.getRisks().size() : 0);
            summary.put("highestRisk", crypto.getHighestRiskLevel() != null
                    ? crypto.getHighestRiskLevel().getDisplayName() : "无");
        }

        return summary;
    }

    private static boolean isConfigExtension(String ext) {
        if (ext == null) {
            return false;
        }
        return Set.of("xml", "yml", "yaml", "properties").contains(ext.toLowerCase());
    }

    public List<RiskAlarm> toRiskAlarms(PipelineResult pipelineResult, Integer systemId, Integer taskId) {
        List<RiskAlarm> riskList = new ArrayList<>();
        Set<String> existDesc = new HashSet<>();

        if (pipelineResult == null) {
            return riskList;
        }

        if (pipelineResult.getMatchResults() != null && !pipelineResult.getMatchResults().isEmpty()) {
            for (MatchEvalResult matchResult : pipelineResult.getMatchResults()) {
                if (matchResult.getVerdict() != EvalVerdict.FAIL) {
                    continue;
                }
                addRiskAlarm(riskList, existDesc, systemId, taskId,
                        mapSeverity(matchResult.getSeverity()),
                        mapModuleRiskType(matchResult.getModuleCode()),
                        buildMatchDesc(matchResult));
            }
        } else if (pipelineResult.getFindings() != null) {
            for (RuleResult ruleResult : pipelineResult.getFindings()) {
                if (!ruleResult.isFinding()) {
                    continue;
                }
                String desc = ruleResult.getRuleName() + "：" + ruleResult.getMessage();
                addRiskAlarm(riskList, existDesc, systemId, taskId,
                        mapSeverity(ruleResult.getSeverity()),
                        2,
                        desc);
            }
        }

        return riskList;
    }

    private void addRiskAlarm(List<RiskAlarm> riskList, Set<String> existDesc,
                              Integer systemId, Integer taskId,
                              int riskLevel, int riskType, String desc) {
        if (desc == null || desc.isBlank() || existDesc.contains(desc)) {
            return;
        }
        RiskAlarm alarm = new RiskAlarm();
        alarm.setSystemId(systemId);
        alarm.setTaskId(taskId);
        alarm.setRiskType(riskType);
        // 正则补充检测只能作为低置信度线索，所有结果统一按低危入库。
        alarm.setRiskLevel(3);
        alarm.setRiskDesc(desc.startsWith("[正则补充检测]") ? desc : "[正则补充检测] " + desc);
        alarm.setHandleStatus(0);
        alarm.setCreateTime(new Date());
        riskList.add(alarm);
        existDesc.add(desc);
    }

    public Map<String, Object> buildRegexSummary(PipelineResult result, String failure) {
        Map<String, Object> summary = new HashMap<>();
        boolean success = result != null && (failure == null || failure.isBlank());
        summary.put("regexAnalyzerEnabled", true);
        summary.put("regexAnalyzerStatus", success ? "SUCCESS" : "FAILED");
        summary.put("regexAnalyzerMessage", success
                ? "原始命中及待核实项保留为检测依据，规则违规单独计数"
                : (failure == null || failure.isBlank() ? "正则补充检测未返回结果" : failure));
        ProjectScanResult scan = success ? result.getScanResult() : null;
        summary.put("regexFilesScanned", scan == null ? 0 : scan.getTotalFileCount());
        summary.put("regexMatchedFiles", success ? matchedFindingFiles(result) : 0);
        summary.put("regexFindingCount", success ? toRiskAlarms(result, null, null).size() : 0);
        return summary;
    }

    public String toMarkdown(PipelineResult result, String failure) {
        StringBuilder out = new StringBuilder("\n\n---\n\n# 正则补充检测（regex-analyzer）\n\n");
        if (result == null) {
            return out.append("- **状态**：FAILED\n- **原因**：")
                    .append(failure == null ? "未返回结果" : failure).append("\n").toString();
        }
        ProjectScanResult scan = result.getScanResult();
        List<RiskAlarm> alarms = toRiskAlarms(result, null, null);
        out.append("- **状态**：SUCCESS\n")
                .append("- **定位**：API/CrySL/Joern 语义分析的正则兜底补充\n")
                .append("- **扫描文件**：").append(scan == null ? 0 : scan.getTotalFileCount()).append("\n")
                .append("- **正则命中文件**：").append(matchedFindingFiles(result)).append("\n")
                .append("- **低危线索**：").append(alarms.size()).append("\n")
                .append("- **风险等级策略**：本模块全部结果固定为低危，需要结合上下文人工复核\n\n");
        for (RiskAlarm alarm : alarms) {
            out.append("- [低危] ").append(alarm.getRiskDesc()).append("\n");
        }
        if (result.getCryptoResult() != null && result.getCryptoResult().getRisks() != null) {
            out.append("\n### 原始正则线索（供复核）\n");
            for (RiskFinding finding : result.getCryptoResult().getRisks()) {
                out.append("- ").append(buildFindingDesc(finding)).append("\n");
            }
        }
        if (result.getMatchResults() != null) {
            for (MatchEvalResult finding : result.getMatchResults()) {
                if (finding.getVerdict() == EvalVerdict.UNKNOWN) {
                    out.append("\n- 待核实：").append(buildMatchDesc(finding)).append("\n");
                }
            }
        }
        return out.toString();
    }

    private int matchedFindingFiles(PipelineResult result) {
        Set<String> files = new HashSet<>();
        if (result != null && result.getCryptoResult() != null && result.getCryptoResult().getRisks() != null) {
            for (RiskFinding finding : result.getCryptoResult().getRisks()) {
                if (finding.getFilePath() != null) files.add(finding.getFilePath().normalize().toString());
            }
        }
        if (result != null && result.getMatchResults() != null) {
            for (MatchEvalResult finding : result.getMatchResults()) {
                if ((finding.getVerdict() == EvalVerdict.FAIL || finding.getVerdict() == EvalVerdict.UNKNOWN)
                        && finding.getFilePath() != null && !finding.getFilePath().isBlank()) {
                    files.add(finding.getFilePath());
                }
            }
        }
        return files.size();
    }

    private String buildFindingDesc(RiskFinding finding) {
        StringBuilder sb = new StringBuilder();
        if (finding.getDescription() != null) {
            sb.append(finding.getDescription());
        }
        if (finding.getFilePath() != null) {
            sb.append(" [").append(finding.getFilePath());
            if (finding.getLineNumber() > 0) {
                sb.append(":").append(finding.getLineNumber());
            }
            sb.append("]");
        }
        if (finding.getRecommendation() != null && !finding.getRecommendation().isBlank()) {
            sb.append(" — 建议：").append(finding.getRecommendation());
        }
        return sb.toString();
    }

    private int mapRiskLevel(RiskLevel level) {
        if (level == null) {
            return 2;
        }
        return switch (level) {
            case CRITICAL, HIGH -> 1;
            case MEDIUM -> 2;
            case LOW, INFO -> 3;
        };
    }

    private int mapSeverity(RuleResult.Severity severity) {
        if (severity == null) {
            return 2;
        }
        return switch (severity) {
            case CRITICAL, HIGH -> 1;
            case MEDIUM -> 2;
            case LOW, INFO -> 3;
        };
    }

    private String buildMatchDesc(MatchEvalResult result) {
        StringBuilder sb = new StringBuilder();
        sb.append("[").append(result.getVerdict()).append("] ")
                .append(result.getRuleCode()).append(" ")
                .append(result.getRuleName()).append("：")
                .append(result.getMessage());
        if (result.getFilePath() != null) {
            sb.append(" [").append(result.getFilePath());
            if (result.getLineNumber() > 0) {
                sb.append(":").append(result.getLineNumber());
            }
            sb.append("]");
        }
        if (result.getStandardCodes() != null && !result.getStandardCodes().isBlank()) {
            sb.append(" 依据：").append(result.getStandardCodes());
        }
        return sb.toString();
    }

    private int mapModuleRiskType(String moduleCode) {
        if (moduleCode == null) {
            return 2;
        }
        return switch (moduleCode.toUpperCase()) {
            case "GM" -> 1;
            case "KM" -> 5;
            case "RV" -> 6;
            default -> 2;
        };
    }

    private int mapRiskType(String riskType) {
        if (riskType == null) {
            return 2;
        }
        String lower = riskType.toLowerCase();
        if (lower.contains("国密") || lower.contains("sm")) {
            return 1;
        }
        if (lower.contains("传输") || lower.contains("ssl") || lower.contains("tls") || lower.contains("http")) {
            return 3;
        }
        if (lower.contains("证书") || lower.contains("cert")) {
            return 4;
        }
        if (lower.contains("访问") || lower.contains("权限")) {
            return 5;
        }
        if (lower.contains("随机") || lower.contains("random")) {
            return 6;
        }
        return 2;
    }
}
