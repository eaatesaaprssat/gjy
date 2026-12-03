package com.cryptoanalyzer.rules.match;

/**
 * 可注入到 CryptoAnalyzer 的匹配规则定义。
 * <p>
 * 由宿主系统从数据库加载后传入，测评逻辑只消费这些字段，不内置业务阈值。
 * </p>
 */
public class MatchRuleDef {

    private String moduleCode;
    private String ruleCode;
    private String matchKey;
    private String algorithmId;
    private String algorithmFamily;
    private String usagePurpose;
    private String allowStatus;
    private String codeNameRegex;
    private String apiNameRegex;
    private String keyLenAllowed;
    private String keyLenRuleType;
    private String workMode;
    private String workModeAllowed;
    private String standardCodes;
    private String codeKeyRegex;
    private String weakRandomRegex;
    private String paramMeaning;
    private String algorithmParamMin;
    private Integer priority = 80;
    private Integer ivRequired;
    private Integer forbidFixed;

    public String getModuleCode() {
        return moduleCode;
    }

    public void setModuleCode(String moduleCode) {
        this.moduleCode = moduleCode;
    }

    public String getRuleCode() {
        return ruleCode;
    }

    public void setRuleCode(String ruleCode) {
        this.ruleCode = ruleCode;
    }

    public String getMatchKey() {
        return matchKey;
    }

    public void setMatchKey(String matchKey) {
        this.matchKey = matchKey;
    }

    public String getAlgorithmId() {
        return algorithmId;
    }

    public void setAlgorithmId(String algorithmId) {
        this.algorithmId = algorithmId;
    }

    public String getAlgorithmFamily() {
        return algorithmFamily;
    }

    public void setAlgorithmFamily(String algorithmFamily) {
        this.algorithmFamily = algorithmFamily;
    }

    public String getUsagePurpose() {
        return usagePurpose;
    }

    public void setUsagePurpose(String usagePurpose) {
        this.usagePurpose = usagePurpose;
    }

    public String getAllowStatus() {
        return allowStatus;
    }

    public void setAllowStatus(String allowStatus) {
        this.allowStatus = allowStatus;
    }

    public String getCodeNameRegex() {
        return codeNameRegex;
    }

    public void setCodeNameRegex(String codeNameRegex) {
        this.codeNameRegex = codeNameRegex;
    }

    public String getApiNameRegex() {
        return apiNameRegex;
    }

    public void setApiNameRegex(String apiNameRegex) {
        this.apiNameRegex = apiNameRegex;
    }

    public String getKeyLenAllowed() {
        return keyLenAllowed;
    }

    public void setKeyLenAllowed(String keyLenAllowed) {
        this.keyLenAllowed = keyLenAllowed;
    }

    public String getKeyLenRuleType() {
        return keyLenRuleType;
    }

    public void setKeyLenRuleType(String keyLenRuleType) {
        this.keyLenRuleType = keyLenRuleType;
    }

    public String getWorkMode() {
        return workMode;
    }

    public void setWorkMode(String workMode) {
        this.workMode = workMode;
    }

    public String getWorkModeAllowed() {
        return workModeAllowed;
    }

    public void setWorkModeAllowed(String workModeAllowed) {
        this.workModeAllowed = workModeAllowed;
    }

    public String getStandardCodes() {
        return standardCodes;
    }

    public void setStandardCodes(String standardCodes) {
        this.standardCodes = standardCodes;
    }

    public String getCodeKeyRegex() {
        return codeKeyRegex;
    }

    public void setCodeKeyRegex(String codeKeyRegex) {
        this.codeKeyRegex = codeKeyRegex;
    }

    public String getWeakRandomRegex() {
        return weakRandomRegex;
    }

    public void setWeakRandomRegex(String weakRandomRegex) {
        this.weakRandomRegex = weakRandomRegex;
    }

    public String getParamMeaning() {
        return paramMeaning;
    }

    public void setParamMeaning(String paramMeaning) {
        this.paramMeaning = paramMeaning;
    }

    public String getAlgorithmParamMin() {
        return algorithmParamMin;
    }

    public void setAlgorithmParamMin(String algorithmParamMin) {
        this.algorithmParamMin = algorithmParamMin;
    }

    public Integer getPriority() {
        return priority == null ? 80 : priority;
    }

    public void setPriority(Integer priority) {
        this.priority = priority;
    }

    public Integer getIvRequired() {
        return ivRequired;
    }

    public void setIvRequired(Integer ivRequired) {
        this.ivRequired = ivRequired;
    }

    public Integer getForbidFixed() {
        return forbidFixed;
    }

    public void setForbidFixed(Integer forbidFixed) {
        this.forbidFixed = forbidFixed;
    }

    public boolean isDeny() {
        return "DENY".equalsIgnoreCase(allowStatus);
    }

    public boolean isConditional() {
        return "CONDITIONAL".equalsIgnoreCase(allowStatus);
    }

    public boolean isAllow() {
        return "ALLOW".equalsIgnoreCase(allowStatus);
    }

    public boolean isImportant() {
        return getPriority() <= 20 || isDeny();
    }
}
