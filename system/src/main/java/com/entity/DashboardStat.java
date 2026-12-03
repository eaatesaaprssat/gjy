package com.entity;

import lombok.Data;

// 看板统计数据

// 封装看板顶部4个统计卡片的数据
@Data
public class DashboardStat {
    // 被测业务系统总数
    private Integer systemTotal;
    // 待处置高危风险数
    private Integer highRiskTotal;
    // 本月测评任务数
    private Integer taskTotal;
    // 系统合规占比（百分比字符串，如"78%"）
    private String complianceRate;
}