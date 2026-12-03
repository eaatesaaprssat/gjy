package com.entity;

import lombok.Data;

// 风险等级分布

// 封装风险等级饼图数据
@Data
public class RiskDistribution {
    private String name; // 风险等级名称（高危/中危/低危）
    private Integer value; // 对应数量
}