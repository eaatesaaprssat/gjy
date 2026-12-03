package com.entity;

import lombok.Data;
import java.util.Date;
import java.util.List;

@Data
public class EvalReport {
    private Integer taskId;
    private Integer reportNumber;
    private String taskName;
    private Integer systemId;
    private String systemName;
    private Date createTime;
    private Date finishTime;
    private Integer riskCount;
    private Integer highCount;
    private Integer midCount;
    private Integer lowCount;
    private Integer unhandledCount;
    /** 测评结论：合规 / 存在风险 */
    private String conclusion;
    /** JAR 生成的 Markdown 测评报告 */
    private String reportContent;
    /** 被测系统源码语言：Java,C/C++,Python,配置 */
    private String codeLanguages;
    private List<RiskAlarm> riskList;
    private List<String> evaluationNotes = new java.util.ArrayList<>();

    public long getLocatedRiskCount() {
        return riskList == null ? 0 : riskList.stream().map(RiskAlarm::getRiskLocation)
                .filter(location -> !location.isEmpty()).distinct().count();
    }
}
