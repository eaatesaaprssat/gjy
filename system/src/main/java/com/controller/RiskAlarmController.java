package com.controller;

import com.entity.RiskAlarm;
import com.service.RiskAlarmService;
import jakarta.servlet.http.HttpSession;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;

import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

@Controller
public class RiskAlarmController {

    @Autowired
    private RiskAlarmService riskAlarmService;

    @GetMapping("/riskAlarm")
    public String toRiskAlarm(Model model, HttpSession session,
                              @RequestParam(value = "handleStatus", required = false) Integer handleStatus,
                              @RequestParam(value = "riskLevel", required = false) Integer riskLevel,
                              @RequestParam(value = "systemId", required = false) Integer systemId,
                              @RequestParam(value = "taskId", required = false) Integer taskId) {
        if (session.getAttribute("loginUser") == null) {
            return "redirect:/login";
        }
        if (systemId == null) {
            model.addAttribute("systems", riskAlarmService.getSystemSummary(handleStatus, riskLevel));
        } else {
            model.addAttribute("systemId", systemId);
            var tasks = riskAlarmService.getTaskSummary(systemId, handleStatus, riskLevel);
            model.addAttribute("multipleTasks", tasks.size() > 1);
            if (tasks.size() > 1 && taskId == null) {
                model.addAttribute("tasks", tasks);
            } else {
                if (taskId == null && tasks.size() == 1) {
                    taskId = ((Number) tasks.get(0).get("taskId")).intValue();
                }
                model.addAttribute("taskId", taskId);
                model.addAttribute("alarmList", riskAlarmService.getSystemAlarms(handleStatus, riskLevel, systemId, taskId));
            }
        }
        Map<String, Integer> stat = riskAlarmService.getStatSummary(systemId, taskId);
        model.addAttribute("stat", stat);
        model.addAttribute("filterHandleStatus", handleStatus);
        model.addAttribute("filterRiskLevel", riskLevel);
        return "riskAlarm";
    }

    @PostMapping("/riskAlarm/handle")
    public String handleAlarm(@RequestParam("id") Integer id,
                              @RequestParam("handleStatus") Integer handleStatus,
                              @RequestParam(value = "handleRemark", required = false) String handleRemark) {
        riskAlarmService.handleAlarm(id, handleStatus, handleRemark);
        return "redirect:/riskAlarm";
    }

    @PostMapping("/riskAlarm/batchHandle")
    public String batchHandle(@RequestParam("ids") String ids,
                              @RequestParam("handleStatus") Integer handleStatus,
                              @RequestParam(value = "handleRemark", required = false) String handleRemark) {
        List<Integer> idList = Arrays.stream(ids.split(","))
                .filter(s -> !s.isBlank())
                .map(Integer::parseInt)
                .collect(Collectors.toList());
        riskAlarmService.batchHandle(idList, handleStatus, handleRemark);
        return "redirect:/riskAlarm";
    }

    @GetMapping("/riskAlarm/delete")
    public String deleteAlarm(@RequestParam("id") Integer id) {
        riskAlarmService.deleteAlarm(id);
        return "redirect:/riskAlarm";
    }

    @PostMapping("/riskAlarm/batchDelete")
    public String batchDelete(@RequestParam("ids") String ids) {
        List<Integer> idList = Arrays.stream(ids.split(","))
                .filter(s -> !s.isBlank())
                .map(Integer::parseInt)
                .collect(Collectors.toList());
        riskAlarmService.batchDelete(idList);
        return "redirect:/riskAlarm";
    }
}
