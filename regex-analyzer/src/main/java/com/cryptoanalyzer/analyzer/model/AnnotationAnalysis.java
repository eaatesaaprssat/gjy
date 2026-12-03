package com.cryptoanalyzer.analyzer.model;

import java.nio.file.Path;

/**
 * Spring Security 等安全注解分析结果。
 */
public class AnnotationAnalysis {

    private final Path filePath;
    private final int lineNumber;
    private final String annotationName;
    private final String targetElement;
    private final String framework;
    private final String detail;

    public AnnotationAnalysis(Path filePath, int lineNumber, String annotationName,
                              String targetElement, String framework, String detail) {
        this.filePath = filePath;
        this.lineNumber = lineNumber;
        this.annotationName = annotationName;
        this.targetElement = targetElement;
        this.framework = framework;
        this.detail = detail;
    }

    public Path getFilePath() {
        return filePath;
    }

    public int getLineNumber() {
        return lineNumber;
    }

    public String getAnnotationName() {
        return annotationName;
    }

    public String getTargetElement() {
        return targetElement;
    }

    public String getFramework() {
        return framework;
    }

    public String getDetail() {
        return detail;
    }

    @Override
    public String toString() {
        return String.format("Annotation[%s L%d: @%s on %s (%s)]",
                filePath.getFileName(), lineNumber, annotationName, targetElement, framework);
    }
}
