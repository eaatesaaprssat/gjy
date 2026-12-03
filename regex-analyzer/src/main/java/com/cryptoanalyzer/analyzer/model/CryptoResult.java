package com.cryptoanalyzer.analyzer.model;

import com.cryptoanalyzer.analyzer.AnalysisResult;
import com.cryptoanalyzer.model.ProjectScanResult;

import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;

/**
 * 加密分析最终结果 —— Analyzer 层的核心输出。
 * <p>
 * 汇总 Import、API、注解、调用链、风险检测等全部分析维度，
 * 供 Rules 层和 Report 层消费。
 * </p>
 */
public class CryptoResult implements AnalysisResult {

    private final ProjectScanResult scanResult;
    private final List<ImportAnalysis> imports;
    private final List<ApiUsageAnalysis> apiUsages;
    private final List<AnnotationAnalysis> annotations;
    private final List<CallChainAnalysis> callChains;
    private final List<RiskFinding> risks;
    private final Map<BusinessScenario, Integer> scenarioStats;

    public CryptoResult(ProjectScanResult scanResult,
                        List<ImportAnalysis> imports,
                        List<ApiUsageAnalysis> apiUsages,
                        List<AnnotationAnalysis> annotations,
                        List<CallChainAnalysis> callChains,
                        List<RiskFinding> risks) {
        this.scanResult = scanResult;
        this.imports = new ArrayList<>(imports);
        this.apiUsages = new ArrayList<>(apiUsages);
        this.annotations = new ArrayList<>(annotations);
        this.callChains = new ArrayList<>(callChains);
        this.risks = new ArrayList<>(risks);
        this.scenarioStats = buildScenarioStats(callChains);
    }

    private Map<BusinessScenario, Integer> buildScenarioStats(List<CallChainAnalysis> chains) {
        Map<BusinessScenario, Integer> stats = new EnumMap<>(BusinessScenario.class);
        for (CallChainAnalysis chain : chains) {
            stats.merge(chain.getScenario(), 1, Integer::sum);
        }
        return stats;
    }

    @Override
    public ProjectScanResult getScanResult() {
        return scanResult;
    }

    @Override
    public String getAnalyzerName() {
        return "CryptoAnalyzer";
    }

    @Override
    public boolean hasFindings() {
        return !risks.isEmpty()
                || !callChains.isEmpty()
                || !apiUsages.isEmpty();
    }

    public List<ImportAnalysis> getImports() {
        return Collections.unmodifiableList(imports);
    }

    public List<ApiUsageAnalysis> getApiUsages() {
        return Collections.unmodifiableList(apiUsages);
    }

    public List<AnnotationAnalysis> getAnnotations() {
        return Collections.unmodifiableList(annotations);
    }

    public List<CallChainAnalysis> getCallChains() {
        return Collections.unmodifiableList(callChains);
    }

    public List<RiskFinding> getRisks() {
        return Collections.unmodifiableList(risks);
    }

    public Map<BusinessScenario, Integer> getScenarioStats() {
        return Collections.unmodifiableMap(scenarioStats);
    }

    /** 获取最高风险等级 */
    public RiskLevel getHighestRiskLevel() {
        return risks.stream()
                .map(RiskFinding::getLevel)
                .max((a, b) -> Integer.compare(a.getWeight(), b.getWeight()))
                .orElse(RiskLevel.INFO);
    }

    /** 按风险等级统计数量 */
    public Map<RiskLevel, Long> getRiskCountByLevel() {
        Map<RiskLevel, Long> counts = new EnumMap<>(RiskLevel.class);
        for (RiskFinding risk : risks) {
            counts.merge(risk.getLevel(), 1L, Long::sum);
        }
        return counts;
    }

    public int getTotalFindingCount() {
        return imports.size() + apiUsages.size() + annotations.size()
                + callChains.size() + risks.size();
    }

    @Override
    public String toString() {
        return String.format(
                "CryptoResult{imports=%d, apis=%d, annotations=%d, callChains=%d, risks=%d, highestRisk=%s}",
                imports.size(), apiUsages.size(), annotations.size(),
                callChains.size(), risks.size(), getHighestRiskLevel().getDisplayName());
    }
}
