package com.cryptoanalyzer.analyzer.model;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

/**
 * Controller → Service → Crypto API 调用链分析结果。
 */
public class CallChainAnalysis {

    /** 调用链节点 */
    public static class ChainNode {
        private final String layer;
        private final String className;
        private final String methodName;
        private final Path filePath;
        private final int lineNumber;

        public ChainNode(String layer, String className, String methodName,
                         Path filePath, int lineNumber) {
            this.layer = layer;
            this.className = className;
            this.methodName = methodName;
            this.filePath = filePath;
            this.lineNumber = lineNumber;
        }

        public String getLayer() {
            return layer;
        }

        public String getClassName() {
            return className;
        }

        public String getMethodName() {
            return methodName;
        }

        public Path getFilePath() {
            return filePath;
        }

        public int getLineNumber() {
            return lineNumber;
        }

        @Override
        public String toString() {
            return String.format("%s.%s.%s", layer, className, methodName);
        }
    }

    private final BusinessScenario scenario;
    private final List<ChainNode> chain;
    private final String cryptoApiInvolved;
    private final RiskLevel riskLevel;
    private final String description;

    public CallChainAnalysis(BusinessScenario scenario, List<ChainNode> chain,
                             String cryptoApiInvolved, RiskLevel riskLevel,
                             String description) {
        this.scenario = scenario;
        this.chain = new ArrayList<>(chain);
        this.cryptoApiInvolved = cryptoApiInvolved;
        this.riskLevel = riskLevel;
        this.description = description;
    }

    public BusinessScenario getScenario() {
        return scenario;
    }

    public List<ChainNode> getChain() {
        return Collections.unmodifiableList(chain);
    }

    public String getCryptoApiInvolved() {
        return cryptoApiInvolved;
    }

    public RiskLevel getRiskLevel() {
        return riskLevel;
    }

    public String getDescription() {
        return description;
    }

    public String getChainDescription() {
        return chain.stream()
                .map(ChainNode::toString)
                .reduce((a, b) -> a + " → " + b)
                .orElse("");
    }

    @Override
    public String toString() {
        return String.format("CallChain[%s: %s - %s]",
                scenario.getDisplayName(), getChainDescription(), cryptoApiInvolved);
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof CallChainAnalysis that)) return false;
        return scenario == that.scenario
                && Objects.equals(getChainDescription(), that.getChainDescription())
                && Objects.equals(cryptoApiInvolved, that.cryptoApiInvolved);
    }

    @Override
    public int hashCode() {
        return Objects.hash(scenario, getChainDescription(), cryptoApiInvolved);
    }
}
