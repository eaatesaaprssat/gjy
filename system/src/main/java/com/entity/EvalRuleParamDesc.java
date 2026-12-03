package com.entity;

import lombok.Data;

@Data
public class EvalRuleParamDesc {
    private Integer id;
    private String category;
    private String paramName;
    private String meaning;
    private String matchMethod;
    private String example;
}
