package com.service;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** JSON model returned by python-analyzer/analyzer.py. */
@JsonIgnoreProperties(ignoreUnknown = true)
public class PythonCryptoAnalysisResult {
    private com.fasterxml.jackson.databind.JsonNode sensitiveData;
    public com.fasterxml.jackson.databind.JsonNode getSensitiveData() { return sensitiveData; }
    public void setSensitiveData(com.fasterxml.jackson.databind.JsonNode value) { sensitiveData = value; }
    private String schemaVersion;
    private String engine;
    private String status;
    private String analysisMode;
    private String cpgStatus;
    private String cpgMessage;
    private int semanticRuleCount;
    private Map<String, Object> cpgStats = new LinkedHashMap<>();
    private Map<String, String> cpgArtifacts = new LinkedHashMap<>();
    private Map<String, Object> protocolStats = new LinkedHashMap<>();
    private String project;
    private int filesScanned;
    private int filesDiscovered;
    private int filesSkippedByLibraryFilter;
    private String filterMode;
    private List<String> matchedLibraries = new ArrayList<>();
    private Map<String, List<String>> libraryFilteredFiles = new LinkedHashMap<>();
    private Map<String, List<String>> fileRuleMatches = new LinkedHashMap<>();
    private Map<String, Double> timings = new LinkedHashMap<>();
    private int findingCount;
    private int parseErrorCount;
    private int commercialRuleCount;
    private List<String> commercialRuleIds = new ArrayList<>();
    private Map<String, Integer> ruleStats = new LinkedHashMap<>();
    private Map<String, Integer> algorithmStats = new LinkedHashMap<>();
    private List<Finding> findings = new ArrayList<>();
    private List<ParseError> parseErrors = new ArrayList<>();
    private String message;
    private String resultFile;
    private String processLog;

    public static PythonCryptoAnalysisResult skipped(String message) {
        PythonCryptoAnalysisResult result = new PythonCryptoAnalysisResult();
        result.status = "SKIPPED";
        result.message = message;
        return result;
    }

    public static PythonCryptoAnalysisResult failed(String message) {
        PythonCryptoAnalysisResult result = new PythonCryptoAnalysisResult();
        result.status = "FAILED";
        result.message = message;
        return result;
    }

    public boolean isComplete() {
        return "SUCCESS".equals(status) || "SKIPPED".equals(status);
    }

    public boolean hasPythonSource() {
        return filesScanned > 0;
    }

    public String getSchemaVersion() { return schemaVersion; }
    public void setSchemaVersion(String schemaVersion) { this.schemaVersion = schemaVersion; }
    public String getEngine() { return engine; }
    public void setEngine(String engine) { this.engine = engine; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public String getAnalysisMode() { return analysisMode; }
    public void setAnalysisMode(String analysisMode) { this.analysisMode = analysisMode; }
    public String getCpgStatus() { return cpgStatus; }
    public void setCpgStatus(String cpgStatus) { this.cpgStatus = cpgStatus; }
    public String getCpgMessage() { return cpgMessage; }
    public void setCpgMessage(String cpgMessage) { this.cpgMessage = cpgMessage; }
    public int getSemanticRuleCount() { return semanticRuleCount; }
    public void setSemanticRuleCount(int semanticRuleCount) { this.semanticRuleCount = semanticRuleCount; }
    public Map<String, Object> getCpgStats() { return cpgStats; }
    public void setCpgStats(Map<String, Object> cpgStats) { this.cpgStats = cpgStats; }
    public Map<String, String> getCpgArtifacts() { return cpgArtifacts; }
    public void setCpgArtifacts(Map<String, String> cpgArtifacts) { this.cpgArtifacts = cpgArtifacts; }
    public Map<String, Object> getProtocolStats() { return protocolStats; }
    public void setProtocolStats(Map<String, Object> protocolStats) { this.protocolStats = protocolStats; }
    public String getProject() { return project; }
    public void setProject(String project) { this.project = project; }
    public int getFilesScanned() { return filesScanned; }
    public void setFilesScanned(int filesScanned) { this.filesScanned = filesScanned; }
    public int getFilesDiscovered() { return filesDiscovered; }
    public void setFilesDiscovered(int filesDiscovered) { this.filesDiscovered = filesDiscovered; }
    public int getFilesSkippedByLibraryFilter() { return filesSkippedByLibraryFilter; }
    public void setFilesSkippedByLibraryFilter(int value) { this.filesSkippedByLibraryFilter = value; }
    public String getFilterMode() { return filterMode; }
    public void setFilterMode(String filterMode) { this.filterMode = filterMode; }
    public List<String> getMatchedLibraries() { return matchedLibraries; }
    public void setMatchedLibraries(List<String> matchedLibraries) { this.matchedLibraries = matchedLibraries; }
    public Map<String, List<String>> getLibraryFilteredFiles() { return libraryFilteredFiles; }
    public void setLibraryFilteredFiles(Map<String, List<String>> value) { this.libraryFilteredFiles = value; }
    public Map<String, List<String>> getFileRuleMatches() { return fileRuleMatches; }
    public void setFileRuleMatches(Map<String, List<String>> value) { this.fileRuleMatches = value; }
    public Map<String, Double> getTimings() { return timings; }
    public void setTimings(Map<String, Double> timings) { this.timings = timings; }
    public int getFindingCount() { return findingCount; }
    public void setFindingCount(int findingCount) { this.findingCount = findingCount; }
    public int getParseErrorCount() { return parseErrorCount; }
    public void setParseErrorCount(int parseErrorCount) { this.parseErrorCount = parseErrorCount; }
    public int getCommercialRuleCount() { return commercialRuleCount; }
    public void setCommercialRuleCount(int commercialRuleCount) { this.commercialRuleCount = commercialRuleCount; }
    public List<String> getCommercialRuleIds() { return commercialRuleIds; }
    public void setCommercialRuleIds(List<String> commercialRuleIds) { this.commercialRuleIds = commercialRuleIds; }
    public Map<String, Integer> getRuleStats() { return ruleStats; }
    public void setRuleStats(Map<String, Integer> ruleStats) { this.ruleStats = ruleStats; }
    public Map<String, Integer> getAlgorithmStats() { return algorithmStats; }
    public void setAlgorithmStats(Map<String, Integer> algorithmStats) { this.algorithmStats = algorithmStats; }
    public List<Finding> getFindings() { return findings; }
    public void setFindings(List<Finding> findings) { this.findings = findings; }
    public List<ParseError> getParseErrors() { return parseErrors; }
    public void setParseErrors(List<ParseError> parseErrors) { this.parseErrors = parseErrors; }
    public String getMessage() { return message; }
    public void setMessage(String message) { this.message = message; }
    public String getResultFile() { return resultFile; }
    public void setResultFile(String resultFile) { this.resultFile = resultFile; }
    public String getProcessLog() { return processLog; }
    public void setProcessLog(String processLog) { this.processLog = processLog; }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class Finding {
        private String ruleId;
        private String title;
        private String severity;
        private String category;
        private String algorithm;
        private String file;
        private int line;
        private int column;
        private String api;
        private String message;
        private String actual;
        private String expected;
        private String evidence;
        private String recommendation;
        private String confidence;
        private Object standardBasis;
        private List<String> dataFlow = new ArrayList<>();

        public String getRuleId() { return ruleId; }
        public void setRuleId(String ruleId) { this.ruleId = ruleId; }
        public String getTitle() { return title; }
        public void setTitle(String title) { this.title = title; }
        public String getSeverity() { return severity; }
        public void setSeverity(String severity) { this.severity = severity; }
        public String getCategory() { return category; }
        public void setCategory(String category) { this.category = category; }
        public String getAlgorithm() { return algorithm; }
        public void setAlgorithm(String algorithm) { this.algorithm = algorithm; }
        public String getFile() { return file; }
        public void setFile(String file) { this.file = file; }
        public int getLine() { return line; }
        public void setLine(int line) { this.line = line; }
        public int getColumn() { return column; }
        public void setColumn(int column) { this.column = column; }
        public String getApi() { return api; }
        public void setApi(String api) { this.api = api; }
        public String getMessage() { return message; }
        public void setMessage(String message) { this.message = message; }
        public String getActual() { return actual; }
        public void setActual(String actual) { this.actual = actual; }
        public String getExpected() { return expected; }
        public void setExpected(String expected) { this.expected = expected; }
        public String getEvidence() { return evidence; }
        public void setEvidence(String evidence) { this.evidence = evidence; }
        public String getRecommendation() { return recommendation; }
        public void setRecommendation(String recommendation) { this.recommendation = recommendation; }
        public String getConfidence() { return confidence; }
        public void setConfidence(String confidence) { this.confidence = confidence; }
        public Object getStandardBasis() { return standardBasis; }
        public void setStandardBasis(Object standardBasis) { this.standardBasis = standardBasis; }
        public List<String> getDataFlow() { return dataFlow; }
        public void setDataFlow(List<String> dataFlow) { this.dataFlow = dataFlow; }
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class ParseError {
        private String file;
        private int line;
        private String message;

        public String getFile() { return file; }
        public void setFile(String file) { this.file = file; }
        public int getLine() { return line; }
        public void setLine(int line) { this.line = line; }
        public String getMessage() { return message; }
        public void setMessage(String message) { this.message = message; }
    }
}
