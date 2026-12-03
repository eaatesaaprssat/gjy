package com.entity;

import lombok.Data;

import java.util.Date;

@Data
public class EvalRuleModule {
    private Integer id;
    private String moduleCode;
    private String moduleName;
    private Integer sortNo;
    private String description;
    private Integer ruleCount;
    private Integer status;
    private Date createTime;
}
