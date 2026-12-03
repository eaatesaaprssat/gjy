package com.entity;

import lombok.Data;
import java.util.Date;

@Data
public class EvalReportRecord {
    private Integer id;
    private Integer taskId;
    private Integer reportNumber;
    private String reportContent;
    private String conclusion;
    private Integer riskCount;
    private Date createTime;
}
