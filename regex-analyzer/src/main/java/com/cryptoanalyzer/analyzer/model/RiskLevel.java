package com.cryptoanalyzer.analyzer.model;

/**
 * 风险等级。
 */
public enum RiskLevel {

    INFO("信息", 0),
    LOW("低危", 1),
    MEDIUM("中危", 2),
    HIGH("高危", 3),
    CRITICAL("严重", 4);

    private final String displayName;
    private final int weight;

    RiskLevel(String displayName, int weight) {
        this.displayName = displayName;
        this.weight = weight;
    }

    public String getDisplayName() {
        return displayName;
    }

    public int getWeight() {
        return weight;
    }

    public boolean isAtLeast(RiskLevel other) {
        return this.weight >= other.weight;
    }
}
