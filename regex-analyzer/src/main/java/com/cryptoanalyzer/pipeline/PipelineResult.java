package com.cryptoanalyzer.pipeline;

import com.cryptoanalyzer.analyzer.model.CryptoResult;
import com.cryptoanalyzer.model.ProjectScanResult;
import com.cryptoanalyzer.rules.RuleResult;
import com.cryptoanalyzer.rules.match.MatchEvalResult;

import java.util.Collections;
import java.util.List;

/**
 * 流水线执行结果，封装四层产出物。
 */
public class PipelineResult {

    private final ProjectScanResult scanResult;
    private final CryptoResult cryptoResult;
    private final List<RuleResult> ruleResults;
    private final List<MatchEvalResult> matchResults;
    private final String report;

    public PipelineResult(ProjectScanResult scanResult, CryptoResult cryptoResult,
                          List<RuleResult> ruleResults, String report) {
        this(scanResult, cryptoResult, ruleResults, report, List.of());
    }

    public PipelineResult(ProjectScanResult scanResult, CryptoResult cryptoResult,
                          List<RuleResult> ruleResults, String report,
                          List<MatchEvalResult> matchResults) {
        this.scanResult = scanResult;
        this.cryptoResult = cryptoResult;
        this.ruleResults = ruleResults;
        this.report = report;
        this.matchResults = matchResults == null ? List.of() : matchResults;
    }

    public ProjectScanResult getScanResult() {
        return scanResult;
    }

    public CryptoResult getCryptoResult() {
        return cryptoResult;
    }

    public List<RuleResult> getRuleResults() {
        return Collections.unmodifiableList(ruleResults);
    }

    public List<RuleResult> getFindings() {
        return ruleResults.stream().filter(RuleResult::isFinding).toList();
    }

    public String getReport() {
        return report;
    }

    public long getFindingCount() {
        return ruleResults.stream().filter(RuleResult::isFinding).count();
    }

    public List<MatchEvalResult> getMatchResults() {
        return Collections.unmodifiableList(matchResults);
    }
}
