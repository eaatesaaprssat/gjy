package com.service;

import com.entity.RiskAlarm;

import java.util.List;
import java.util.Map;

public class EvaluateResult {
    private final List<RiskAlarm> riskList;
    private final Map<String, Object> scanSummary;

    public EvaluateResult(List<RiskAlarm> riskList, Map<String, Object> scanSummary) {
        this.riskList = riskList;
        this.scanSummary = scanSummary;
    }

    public List<RiskAlarm> getRiskList() {
        return riskList;
    }

    public Map<String, Object> getScanSummary() {
        return scanSummary;
    }
}
