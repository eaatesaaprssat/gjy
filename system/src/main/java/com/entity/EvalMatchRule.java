package com.entity;

import lombok.Data;

import java.util.Date;

@Data
public class EvalMatchRule {
    private Integer id;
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
    private String minSecurityBits;
    private String curveOrParamSet;
    private String digestAllowed;
    private String workModeAllowed;
    private String paddingAllowed;
    private Integer configConsistency;
    private Integer forbidDowngrade;
    private String standardCodes;
    private String tagLenAllowed;
    private String keyParamCheck;
    private String keyLenRuleType;
    private String algorithmParamMin;
    private String workMode;
    private String ivLenAllowed;
    private String tagMinBits;
    private Integer saltMinBytes;
    private Integer iterMin;
    private Integer memoryMinKib;
    private String paramMeaning;
    private String keyType;
    private String keyLenMinBits;
    private String genSourceAllowed;
    private String storageMediaAllowed;
    private String codeKeyRegex;
    private String randomSourceAllowed;
    private Integer ivRequired;
    private Integer ivUnique;
    private Integer ivUnpredictable;
    private Integer forbidFixed;
    private Integer forbidReuse;
    private Integer ephemeralRequired;
    private String weakRandomRegex;
    private String ephemeralLower;
    private String ephemeralUpper;
    private Integer priority;
    private Integer status;
    private Date createTime;

    /** 关联查询：模块名称 */
    private String moduleName;
}
