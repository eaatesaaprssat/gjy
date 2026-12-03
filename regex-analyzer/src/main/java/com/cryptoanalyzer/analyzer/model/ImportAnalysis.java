package com.cryptoanalyzer.analyzer.model;

import java.nio.file.Path;
import java.util.Objects;

/**
 * Import 分析结果。
 */
public class ImportAnalysis {

    private final Path filePath;
    private final int lineNumber;
    private final String importStatement;
    private final String packagePrefix;
    private final String category;

    public ImportAnalysis(Path filePath, int lineNumber, String importStatement,
                          String packagePrefix, String category) {
        this.filePath = filePath;
        this.lineNumber = lineNumber;
        this.importStatement = importStatement;
        this.packagePrefix = packagePrefix;
        this.category = category;
    }

    public Path getFilePath() {
        return filePath;
    }

    public int getLineNumber() {
        return lineNumber;
    }

    public String getImportStatement() {
        return importStatement;
    }

    public String getPackagePrefix() {
        return packagePrefix;
    }

    public String getCategory() {
        return category;
    }

    @Override
    public String toString() {
        return String.format("Import[%s L%d: %s (%s)]", filePath.getFileName(),
                lineNumber, importStatement, category);
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof ImportAnalysis that)) return false;
        return lineNumber == that.lineNumber
                && Objects.equals(filePath, that.filePath)
                && Objects.equals(importStatement, that.importStatement);
    }

    @Override
    public int hashCode() {
        return Objects.hash(filePath, lineNumber, importStatement);
    }
}
