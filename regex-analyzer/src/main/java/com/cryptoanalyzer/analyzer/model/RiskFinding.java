package com.cryptoanalyzer.analyzer.model;

import java.nio.file.Path;
import java.util.Objects;

/**
 * 安全风险发现项。
 */
public class RiskFinding {

    private final RiskLevel level;
    private final String riskType;
    private final String description;
    private final Path filePath;
    private final int lineNumber;
    private final String codeSnippet;
    private final CryptoAlgorithm relatedAlgorithm;
    private final String recommendation;

    public RiskFinding(RiskLevel level, String riskType, String description,
                       Path filePath, int lineNumber, String codeSnippet,
                       CryptoAlgorithm relatedAlgorithm, String recommendation) {
        this.level = level;
        this.riskType = riskType;
        this.description = description;
        this.filePath = filePath;
        this.lineNumber = lineNumber;
        this.codeSnippet = codeSnippet;
        this.relatedAlgorithm = relatedAlgorithm;
        this.recommendation = recommendation;
    }

    public RiskLevel getLevel() {
        return level;
    }

    public String getRiskType() {
        return riskType;
    }

    public String getDescription() {
        return description;
    }

    public Path getFilePath() {
        return filePath;
    }

    public int getLineNumber() {
        return lineNumber;
    }

    public String getCodeSnippet() {
        return codeSnippet;
    }

    public CryptoAlgorithm getRelatedAlgorithm() {
        return relatedAlgorithm;
    }

    public String getRecommendation() {
        return recommendation;
    }

    @Override
    public String toString() {
        return String.format("[%s] %s @ %s:%d - %s",
                level.getDisplayName(), riskType, filePath.getFileName(),
                lineNumber, description);
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof RiskFinding that)) return false;
        return lineNumber == that.lineNumber
                && level == that.level
                && Objects.equals(riskType, that.riskType)
                && Objects.equals(filePath, that.filePath);
    }

    @Override
    public int hashCode() {
        return Objects.hash(level, riskType, filePath, lineNumber);
    }
}
