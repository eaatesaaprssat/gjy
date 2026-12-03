package com.cryptoanalyzer.rules.match;

import com.cryptoanalyzer.model.CodeMatch;
import com.cryptoanalyzer.model.FileScanResult;
import com.cryptoanalyzer.model.MatchCategory;
import com.cryptoanalyzer.rules.RuleResult;

import java.nio.file.Path;

/**
 * 基于匹配规则的单条测评结果。
 */
public class MatchEvalResult {

    private final String ruleCode;
    private final String ruleName;
    private final String moduleCode;
    private final String allowStatus;
    private final EvalVerdict verdict;
    private final RuleResult.Severity severity;
    private final String message;
    private final String recommendation;
    private final String standardCodes;
    private final String filePath;
    private final int lineNumber;
    private final String snippet;

    public MatchEvalResult(String ruleCode, String ruleName, String moduleCode, String allowStatus,
                           EvalVerdict verdict, RuleResult.Severity severity,
                           String message, String recommendation, String standardCodes,
                           String filePath, int lineNumber, String snippet) {
        this.ruleCode = ruleCode;
        this.ruleName = ruleName;
        this.moduleCode = moduleCode;
        this.allowStatus = allowStatus;
        this.verdict = verdict;
        this.severity = severity;
        this.message = message;
        this.recommendation = recommendation;
        this.standardCodes = standardCodes;
        this.filePath = filePath;
        this.lineNumber = lineNumber;
        this.snippet = snippet;
    }

    public String getRuleCode() {
        return ruleCode;
    }

    public String getRuleName() {
        return ruleName;
    }

    public String getModuleCode() {
        return moduleCode;
    }

    public String getAllowStatus() {
        return allowStatus;
    }

    public EvalVerdict getVerdict() {
        return verdict;
    }

    public RuleResult.Severity getSeverity() {
        return severity;
    }

    public String getMessage() {
        return message;
    }

    public String getRecommendation() {
        return recommendation;
    }

    public String getStandardCodes() {
        return standardCodes;
    }

    public String getFilePath() {
        return filePath;
    }

    public int getLineNumber() {
        return lineNumber;
    }

    public String getSnippet() {
        return snippet;
    }

    public boolean isFinding() {
        return verdict == EvalVerdict.FAIL
                || (verdict == EvalVerdict.UNKNOWN && severity.ordinal() >= RuleResult.Severity.LOW.ordinal());
    }

    public RuleResult toRuleResult() {
        Path path = filePath == null || filePath.isBlank() ? Path.of(".") : Path.of(filePath);
        CodeMatch match = new CodeMatch(
                lineNumber,
                snippet == null ? "" : snippet,
                ruleCode,
                MatchCategory.KEYWORD,
                message
        );
        FileScanResult file = new FileScanResult(path, "src", java.util.List.of(match), 0);
        String prefix = "[" + verdict + "/" + allowStatus + "] ";
        return new RuleResult(ruleCode, ruleName, severity, prefix + message, file, match, recommendation);
    }
}
