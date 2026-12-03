package com.entity;

import lombok.Data;
import java.util.Date;

@Data
public class EvalRule {
    private Integer id;
    /** 关联标准/指标ID */
    private Integer standardId;
    /** 规则名称 */
    private String ruleName;
    /** 规则类型：1=正则匹配 2=正则提取+阈值 3=关键词匹配 */
    private Integer ruleType;
    /** 匹配模式（正则或关键词） */
    private String pattern;
    /** 阈值（ruleType=2时使用） */
    private Integer thresholdValue;
    /** 比较方式：lt/le/eq/gt/ge，默认 lt */
    private String compareOp;
    /** 风险类型 */
    private Integer riskType;
    /** 风险等级：1=高危 2=中危 3=低危 */
    private Integer riskLevel;
    /** 告警描述模板，{0}为提取值占位 */
    private String alarmTemplate;
    /** 状态：0=禁用 1=启用 */
    private Integer status;
    private Date createTime;

    /** 关联查询：标准编号 */
    private String standardCode;
    /** 关联查询：指标名称 */
    private String indicatorName;
}
