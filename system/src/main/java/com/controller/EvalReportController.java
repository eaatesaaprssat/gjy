package com.controller;

import com.entity.EvalReport;
import com.service.EvalReportService;
import jakarta.servlet.http.HttpSession;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;

import java.util.List;

@Controller
public class EvalReportController {

    @Autowired
    private EvalReportService evalReportService;

    @GetMapping("/evalReport")
    public String toEvalReport(Model model, HttpSession session) {
        if (session.getAttribute("loginUser") == null) {
            return "redirect:/login";
        }
        List<EvalReport> reportList = evalReportService.getReportList();
        EvalReportService.MapStat stat = evalReportService.getReportStat();
        model.addAttribute("reportList", reportList);
        model.addAttribute("stat", stat);
        return "evalReport";
    }

    @GetMapping("/evalReport/detail")
    public String reportDetail(@RequestParam("taskId") Integer taskId,
                               Model model, HttpSession session) {
        if (session.getAttribute("loginUser") == null) {
            return "redirect:/login";
        }
        EvalReport report = evalReportService.getReportDetail(taskId);
        if (report == null) {
            return "redirect:/evalReport";
        }
        model.addAttribute("report", report);
        model.addAttribute("performanceDiagnostics", performanceDiagnostics(report.getReportContent()));
        return "evalReportDetail";
    }
    static java.util.List<String> performanceDiagnostics(String content) {
        if (content == null) return java.util.List.of();
        var lines = new java.util.ArrayList<String>();
        boolean reading = false;
        for (String line : content.split("\\R")) {
            if (line.matches("^#{1,6}\\s+性能诊断\\s*$")) {
                reading = true;
                continue;
            }
            if (!reading) continue;
            if (line.matches("^#{1,6}\\s+.*") || line.matches("\\s*---+\\s*")) break;
            if (line.startsWith("- ")) lines.add(line.substring(2).replace("**", "").replace("`", ""));
        }
        return lines;
    }
}
