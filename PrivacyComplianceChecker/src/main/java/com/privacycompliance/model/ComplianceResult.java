package com.privacycompliance.model;

import java.util.List;
import java.util.Map;

public record ComplianceResult(String conclusion, int totalRules, int compliantRules,
                               int nonCompliantRules, int notApplicableRules, int manualReviewRules,
                               Map<String, DomainSummary> domains, List<Finding> findings) {
    public String getConclusion(){return conclusion;} public int getTotalRules(){return totalRules;}
    public int getCompliantRules(){return compliantRules;} public int getNonCompliantRules(){return nonCompliantRules;}
    public int getNotApplicableRules(){return notApplicableRules;} public int getManualReviewRules(){return manualReviewRules;}
    public Map<String,DomainSummary> getDomains(){return domains;} public List<Finding> getFindings(){return findings;}
    public record DomainSummary(String code, String name, int total, int passed, int failed, int manual) {}
    public record Finding(String ruleCode, String domainCode, String domainName, String ruleName,
                          String severity, String status, List<String> missingElements,
                          List<String> evidence, String legalBasis) {
        public String getRuleCode(){return ruleCode;} public String getDomainCode(){return domainCode;}
        public String getDomainName(){return domainName;} public String getRuleName(){return ruleName;}
        public String getSeverity(){return severity;} public String getStatus(){return status;}
        public List<String> getMissingElements(){return missingElements;} public List<String> getEvidence(){return evidence;}
        public String getLegalBasis(){return legalBasis;}
    }
}
