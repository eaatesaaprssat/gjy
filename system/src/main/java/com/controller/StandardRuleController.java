package com.controller;

import com.entity.EvalMatchRule;
import com.entity.EvalRule;
import com.entity.EvalRuleModule;
import com.entity.EvalRuleParamDesc;
import com.entity.EvalStandard;
import com.service.StandardRuleService;
import jakarta.servlet.http.HttpSession;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;

import java.util.List;

@Controller
public class StandardRuleController {

    @Autowired
    private StandardRuleService standardRuleService;

    @GetMapping("/standardRule")
    public String toStandardRule(Model model, HttpSession session) {
        if (session.getAttribute("loginUser") == null) {
            return "redirect:/login";
        }
        try {
            List<EvalRuleModule> moduleList = standardRuleService.getAllModules();
            model.addAttribute("moduleList", moduleList);
        } catch (Exception e) {
            model.addAttribute("moduleList", List.of());
        }
        return "standardRule";
    }

    @GetMapping("/standardRule/module")
    public String toModule(Model model, HttpSession session,
                           @RequestParam("code") String code) {
        if (session.getAttribute("loginUser") == null) {
            return "redirect:/login";
        }
        EvalRuleModule module = standardRuleService.getModule(code);
        if (module == null) {
            return "redirect:/standardRule";
        }
        List<EvalMatchRule> ruleList = standardRuleService.getMatchRulesByModule(code);
        model.addAttribute("module", module);
        model.addAttribute("ruleList", ruleList);
        return "matchRuleModule";
    }

    @GetMapping("/standardRule/params")
    public String toParams(Model model, HttpSession session) {
        if (session.getAttribute("loginUser") == null) {
            return "redirect:/login";
        }
        List<EvalRuleParamDesc> paramList = standardRuleService.getParamDescriptions();
        model.addAttribute("paramList", paramList);
        return "matchRuleParams";
    }

}
