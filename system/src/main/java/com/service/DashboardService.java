package com.service;

import com.entity.DashboardStat;
import com.entity.RiskAlarm;
import com.entity.RiskDistribution;
import com.mapper.DashboardMapper;
import com.mapper.RiskAlarmMapper;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import java.util.List;

@Service
public class DashboardService {

    @Autowired
    private DashboardMapper dashboardMapper;

    @Autowired
    private RiskAlarmMapper riskAlarmMapper;

    // 获取看板统计数据
    public DashboardStat getDashboardStat() {
        return dashboardMapper.getDashboardStat();
    }

    // 获取未处置风险告警列表
    public List<RiskAlarm> getUnDisposedRiskAlerts() {
        return riskAlarmMapper.getUnDisposedRiskAlerts();
    }

    // 获取风险等级分布数据
    public List<RiskDistribution> getRiskDistribution() {
        return riskAlarmMapper.getRiskDistribution();
    }
}