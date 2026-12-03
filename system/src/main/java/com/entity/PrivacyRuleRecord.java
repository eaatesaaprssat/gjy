package com.entity;

public class PrivacyRuleRecord {
    private Long id;
    private String ruleCode;
    private String domainCode;
    private String domainName;
    private String ruleName;
    private String severity;
    private String applicability;
    private Boolean disclosureCheckable;
    private String categoriesJson;
    private String verbsJson;
    private String requiredElementsJson;
    private String legalBasis;
    private Integer sortOrder;

    public Long getId(){return id;} public void setId(Long v){id=v;}
    public String getRuleCode(){return ruleCode;} public void setRuleCode(String v){ruleCode=v;}
    public String getDomainCode(){return domainCode;} public void setDomainCode(String v){domainCode=v;}
    public String getDomainName(){return domainName;} public void setDomainName(String v){domainName=v;}
    public String getRuleName(){return ruleName;} public void setRuleName(String v){ruleName=v;}
    public String getSeverity(){return severity;} public void setSeverity(String v){severity=v;}
    public String getApplicability(){return applicability;} public void setApplicability(String v){applicability=v;}
    public Boolean getDisclosureCheckable(){return disclosureCheckable;} public void setDisclosureCheckable(Boolean v){disclosureCheckable=v;}
    public String getCategoriesJson(){return categoriesJson;} public void setCategoriesJson(String v){categoriesJson=v;}
    public String getVerbsJson(){return verbsJson;} public void setVerbsJson(String v){verbsJson=v;}
    public String getRequiredElementsJson(){return requiredElementsJson;} public void setRequiredElementsJson(String v){requiredElementsJson=v;}
    public String getLegalBasis(){return legalBasis;} public void setLegalBasis(String v){legalBasis=v;}
    public Integer getSortOrder(){return sortOrder;} public void setSortOrder(Integer v){sortOrder=v;}
}
