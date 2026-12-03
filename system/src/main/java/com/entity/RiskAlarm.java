package com.entity;

import lombok.Data;
import java.util.Date;

@Data
public class RiskAlarm {
    private Integer id;
    private Integer systemId;
    private Integer taskId;
    private Integer riskType;
    private Integer riskLevel;
    private String riskDesc;
    private Integer handleStatus;
    private Date createTime;
    /** 处置备注 */
    private String handleRemark;
    /** 处置时间 */
    private Date handleTime;

    // 关联字段
    private String systemName;
    private String taskName;

    // 必须无参构造，Mybatis批量插入需要
    private static final java.util.regex.Pattern PREFIX = java.util.regex.Pattern.compile("^(?:\\[([^\\]]+)\\]|【([^】]+)】)\\s*");
    private static final java.util.regex.Pattern LOCATION = java.util.regex.Pattern.compile("\\[([^\\[\\]\\r\\n]+:\\d+)\\]");
    private static final java.util.regex.Pattern RULE_CODE = java.util.regex.Pattern.compile("^([A-Z]{2,}\\d{2,})(?:\\s+\\1)*\\s+");

    public String getDetectionSource() {
        var prefix = PREFIX.matcher(riskDesc == null ? "" : riskDesc);
        if (!prefix.find()) return "—";
        return prefix.group(1) == null ? prefix.group(2) : prefix.group(1);
    }

    public String getRiskLocation() {
        var match = LOCATION.matcher(riskDesc == null ? "" : riskDesc);
        if (!match.find()) return "";
        return match.group(1).replace('\\', '/').replaceFirst("(?i)^.*?/users/\\d+/uploads/[^/]+/", "");
    }

    public String getDetectionRule() {
        String body = PREFIX.matcher(riskDesc == null ? "" : riskDesc).replaceFirst("");
        var tags = new java.util.ArrayList<String>();
        var prefix = PREFIX.matcher(body);
        while (prefix.find()) {
            tags.add(prefix.group(1) == null ? prefix.group(2) : prefix.group(1));
            body = body.substring(prefix.end());
            prefix = PREFIX.matcher(body);
        }
        var code = RULE_CODE.matcher(body);
        if (code.find()) tags.add(code.group(1));
        return tags.isEmpty() ? "—" : String.join(" · ", tags);
    }

    public String getRiskSummary() {
        String body = riskDesc == null ? "" : riskDesc;
        var prefix = PREFIX.matcher(body);
        while (prefix.find()) {
            body = body.substring(prefix.end());
            prefix = PREFIX.matcher(body);
        }
        body = RULE_CODE.matcher(body).replaceFirst("");
        var location = LOCATION.matcher(body);
        if (location.find()) body = body.substring(0, location.start());
        String summary = body.split("；(?:实际|要求|建议|算法|API|原因)[：:]", 2)[0].strip();
        if (riskDesc != null && riskDesc.contains("[CrySL/")) {
            String category = getDetectionRule();
            return category.substring(category.lastIndexOf('/') + 1) + "：" + summary;
        }
        return summary;
    }
    public RiskAlarm(){}


}