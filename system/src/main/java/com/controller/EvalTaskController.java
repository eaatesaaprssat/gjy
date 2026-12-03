package com.controller;

import com.entity.BizSystem;
import com.entity.EvalTask;
import com.entity.RiskAlarm;
import com.entity.SysUser;
import com.service.EvalTaskService;
import com.service.EvaluateResult;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;
import jakarta.servlet.http.HttpSession;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

@Controller
public class EvalTaskController {
    @org.springframework.web.bind.annotation.InitBinder
    public void bind(org.springframework.web.bind.WebDataBinder binder) {
        binder.setAllowedFields("systemId","taskName");
    }

    @Autowired
    private EvalTaskService evalTaskService;

    @ResponseBody
    @PostMapping("/evalTask/api/start")
    public Map<String, Object> startEvalApi(@RequestParam("taskId") Integer taskId, HttpSession session) {
        try {
            evalTaskService.startEvaluate(taskId, (SysUser) session.getAttribute("loginUser"));
            return Map.of("success", true, "taskId", taskId, "taskStatus", 1,
                    "msg", "任务已开始后台执行，可切换页面");
        } catch (RuntimeException e) {
            return Map.of("success", false, "type", "error", "msg", e.getMessage());
        }
    }

    @ResponseBody
    @GetMapping("/evalTask/api/status")
    public Map<String, Object> evaluationStatus(@RequestParam("taskId") Integer taskId) {
        return evalTaskService.getEvaluationStatus(taskId);
    }

    @ResponseBody
    @GetMapping("/evalTask/api/name-exists")
    public Map<String, Object> taskNameExists(@RequestParam("name") String name) {
        return Map.of("exists", evalTaskService.taskNameExists(name));
    }

    // 页面跳转接口不变
    @GetMapping("/evalTask")
    public String toEvalTask(Model model, HttpSession session, @RequestParam(value="taskName", required=false) String taskName) {
        if(session.getAttribute("loginUser") == null){
            return "redirect:/login";
        }
        List<EvalTask> taskList = evalTaskService.getAllTask();
        List<BizSystem> accessSysList = evalTaskService.getAccessSystemList();
        String keyword = taskName == null ? "" : taskName.trim();
        model.addAttribute("taskNameQuery", keyword);
        model.addAttribute("taskList", taskList);
        model.addAttribute("accessSysList", accessSysList);
        return "evalTask";
    }

    @PostMapping("/evalTask/add")
    public String addTask(EvalTask task, HttpSession session,
                          org.springframework.web.servlet.mvc.support.RedirectAttributes redirect) {
        SysUser loginUser = (SysUser) session.getAttribute("loginUser");
        if (loginUser == null) return "redirect:/login";
        task.setCreateUser(loginUser.getId());
        try {
            evalTaskService.addTask(task);
            redirect.addFlashAttribute("msg", "✅ 任务创建成功");
        } catch (IllegalArgumentException e) {
            redirect.addFlashAttribute("msg", "⚠️ " + e.getMessage());
        }
        return "redirect:/evalTask";
    }

    // 【废弃原页面跳转测评接口，新增JSON异步接口】
    @ResponseBody
    @PostMapping("/evalTask/api/run")
    public Map<String,Object> runEvalApi(@RequestParam("taskId") Integer taskId) {
        Map<String,Object> resultMap = new HashMap<>();
        try {
            EvaluateResult evalResult = evalTaskService.runEvaluate(taskId);
            List<RiskAlarm> riskList = evalResult.getRiskList();
            resultMap.put("success", true);
            resultMap.put("riskCount", riskList.size());
            resultMap.put("riskList", riskList);
            resultMap.put("scanSummary", evalResult.getScanSummary());
            resultMap.put("msg", "测评完成，共发现 " + riskList.size() + " 条风险，具体执行结果见报告");
            resultMap.put("type", "success");
            resultMap.put("reportUrl", "/evalReport/detail?taskId=" + taskId);
        } catch (RuntimeException e) {
            resultMap.put("success", false);
            resultMap.put("msg", "❌ 测评执行失败：" + e.getMessage());
            resultMap.put("type", "error");
        } catch (Exception e) {
            resultMap.put("success", false);
            resultMap.put("msg", "❌ 系统异常，测评失败：" + e.getMessage());
            resultMap.put("type", "error");
            e.printStackTrace();
        }
        return resultMap;
    }

    // 删除接口不变
    @GetMapping("/evalTask/delete")
    public String deleteTask(@RequestParam("id") Integer id, org.springframework.web.servlet.mvc.support.RedirectAttributes redirect) {
        try {
            evalTaskService.deleteTask(id);
            redirect.addFlashAttribute("msg", "任务删除成功");
        } catch (IllegalStateException e) {
            redirect.addFlashAttribute("msg", e.getMessage());
        }
        return "redirect:/evalTask";
    }
}
