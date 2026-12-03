package com.cryptoanalyzer.rules;

import com.cryptoanalyzer.model.CodeMatch;
import com.cryptoanalyzer.model.FileScanResult;

import java.util.Objects;

/**
 * 单条规则的检查结果。
 */
public class RuleResult {

    /** 风险等级 */
    public enum Severity {
        INFO, LOW, MEDIUM, HIGH, CRITICAL
    }

    private final String ruleId;
    private final String ruleName;
    private final Severity severity;
    private final String message;
    private final FileScanResult fileResult;
    private final CodeMatch codeMatch;
    private final String recommendation;

    public RuleResult(String ruleId, String ruleName, Severity severity,
                      String message, FileScanResult fileResult,
                      CodeMatch codeMatch, String recommendation) {
        this.ruleId = ruleId;
        this.ruleName = ruleName;
        this.severity = severity;
        this.message = message;
        this.fileResult = fileResult;
        this.codeMatch = codeMatch;
        this.recommendation = recommendation;
    }

    public String getRuleId() {
        return ruleId;
    }

    public String getRuleName() {
        return ruleName;
    }

    public Severity getSeverity() {
        return severity;
    }

    public String getMessage() {
        return message;
    }

    public FileScanResult getFileResult() {
        return fileResult;
    }

    public CodeMatch getCodeMatch() {
        return codeMatch;
    }

    public String getRecommendation() {
        return recommendation;
    }

    public boolean isFinding() {
        return severity.ordinal() >= Severity.LOW.ordinal();
    }

    @Override
    public String toString() {
        return String.format("[%s] %s - %s (%s)",
                severity, ruleName, message, fileResult.getFilePath());
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof RuleResult that)) return false;
        return Objects.equals(ruleId, that.ruleId)
                && severity == that.severity
                && Objects.equals(message, that.message)
                && Objects.equals(fileResult.getFilePath(), that.fileResult.getFilePath())
                && codeMatch.getLineNumber() == that.codeMatch.getLineNumber();
    }

    @Override
    public int hashCode() {
        return Objects.hash(ruleId, severity, message,
                fileResult.getFilePath(), codeMatch.getLineNumber());
    }
}
