package com.cryptoanalyzer.analyzer.model;

import java.nio.file.Path;

/**
 * 加密 API 使用分析结果。
 */
public class ApiUsageAnalysis {

    private final Path filePath;
    private final int lineNumber;
    private final String apiName;
    private final String usageContext;
    private final CryptoAlgorithm algorithm;
    private final String className;
    private final String methodName;

    public ApiUsageAnalysis(Path filePath, int lineNumber, String apiName,
                            String usageContext, CryptoAlgorithm algorithm,
                            String className, String methodName) {
        this.filePath = filePath;
        this.lineNumber = lineNumber;
        this.apiName = apiName;
        this.usageContext = usageContext;
        this.algorithm = algorithm;
        this.className = className;
        this.methodName = methodName;
    }

    public Path getFilePath() {
        return filePath;
    }

    public int getLineNumber() {
        return lineNumber;
    }

    public String getApiName() {
        return apiName;
    }

    public String getUsageContext() {
        return usageContext;
    }

    public CryptoAlgorithm getAlgorithm() {
        return algorithm;
    }

    public String getClassName() {
        return className;
    }

    public String getMethodName() {
        return methodName;
    }

    @Override
    public String toString() {
        return String.format("Api[%s.%s L%d: %s -> %s]",
                className, methodName, lineNumber, apiName, algorithm.getDisplayName());
    }
}
