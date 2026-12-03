package com.controller;

import com.entity.DashboardStat;
import com.entity.RiskAlarm;
import com.entity.RiskDistribution;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.service.DashboardService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;

import jakarta.servlet.http.HttpSession;
import java.util.List;

@Controller
public class DashboardController {

    @Autowired
    private DashboardService dashboardService;

    // 唯一dashboard访问接口，增加登录拦截
    @GetMapping("/dashboard")
    public String dashboard(Model model, HttpSession session) {
        // 未登录强制跳转登录页
        if (session.getAttribute("loginUser") == null) {
            return "redirect:/login";
        }
        // 查询所有看板数据
        DashboardStat stat = dashboardService.getDashboardStat();
        List<RiskAlarm> riskAlerts = dashboardService.getUnDisposedRiskAlerts();
        List<RiskDistribution> riskDistribution = dashboardService.getRiskDistribution();

        model.addAttribute("stat", stat);
        model.addAttribute("riskAlerts", riskAlerts);
        model.addAttribute("riskDistribution", riskDistribution);

        return "dashboard";
    }

    // 全局注入饼图JSON字符串，供echarts使用
    @ModelAttribute("riskDistributionStr")
    public String getRiskDistributionJson() throws Exception {
        List<RiskDistribution> riskDistributionList = dashboardService.getRiskDistribution();
        ObjectMapper objectMapper = new ObjectMapper();
        return objectMapper.writeValueAsString(riskDistributionList);
    }
}