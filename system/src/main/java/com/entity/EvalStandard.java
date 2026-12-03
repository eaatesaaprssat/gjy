package com.entity;

import lombok.Data;
import java.util.Date;

@Data
public class EvalStandard {
    private Integer id;
    /** 标准编号，如 GB/T 39786-2021 */
    private String standardCode;
    /** 标准/规则名称 */
    private String standardName;
    /** 类型：1=国家标准 2=行业标准 3=自建规则 */
    private Integer standardType;
    /** 条款编号，结构化拆解 */
    private String clauseNo;
    /** 统一测评指标编码 */
    private String indicatorCode;
    /** 统一测评指标名称 */
    private String indicatorName;
    /** 描述说明 */
    private String description;
    /** 状态：0=禁用 1=启用 */
    private Integer status;
    private Date createTime;
}
