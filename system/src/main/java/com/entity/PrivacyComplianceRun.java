package com.entity;

public class PrivacyComplianceRun {
    private Long id;
    private String fileName;
    private Integer csvRowCount;
    private String conclusion;
    private Integer totalRules;
    private Integer compliantRules;
    private Integer nonCompliantRules;
    private Integer notApplicableRules;
    private Integer manualReviewRules;

    public Long getId(){return id;} public void setId(Long v){id=v;}
    public String getFileName(){return fileName;} public void setFileName(String v){fileName=v;}
    public Integer getCsvRowCount(){return csvRowCount;} public void setCsvRowCount(Integer v){csvRowCount=v;}
    public String getConclusion(){return conclusion;} public void setConclusion(String v){conclusion=v;}
    public Integer getTotalRules(){return totalRules;} public void setTotalRules(Integer v){totalRules=v;}
    public Integer getCompliantRules(){return compliantRules;} public void setCompliantRules(Integer v){compliantRules=v;}
    public Integer getNonCompliantRules(){return nonCompliantRules;} public void setNonCompliantRules(Integer v){nonCompliantRules=v;}
    public Integer getNotApplicableRules(){return notApplicableRules;} public void setNotApplicableRules(Integer v){notApplicableRules=v;}
    public Integer getManualReviewRules(){return manualReviewRules;} public void setManualReviewRules(Integer v){manualReviewRules=v;}
}
