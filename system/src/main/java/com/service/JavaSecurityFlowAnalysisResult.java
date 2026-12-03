package com.service;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

/** JSON model returned by java-analyzer/analyzer.py. */
@JsonIgnoreProperties(ignoreUnknown = true)
public class JavaSecurityFlowAnalysisResult extends CppCryptoAnalysisResult {
    public static JavaSecurityFlowAnalysisResult skipped(String message) {
        JavaSecurityFlowAnalysisResult result = new JavaSecurityFlowAnalysisResult();
        result.setStatus("SKIPPED");
        result.setMessage(message);
        return result;
    }

    public static JavaSecurityFlowAnalysisResult failed(String message) {
        JavaSecurityFlowAnalysisResult result = new JavaSecurityFlowAnalysisResult();
        result.setStatus("FAILED");
        result.setMessage(message);
        return result;
    }
}
