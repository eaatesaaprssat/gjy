package com.controller;

import com.service.PrivacyComplianceService;
import jakarta.servlet.http.HttpSession;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

@Controller
public class PrivacyComplianceController {
    @Autowired private PrivacyComplianceService service;

    @GetMapping("/privacyCompliance")
    public String page(HttpSession session) {
        if(session.getAttribute("loginUser")==null) return "redirect:/login";
        return "privacyCompliance";
    }

    @PostMapping("/privacyCompliance/check")
    public String check(@RequestParam("file") MultipartFile file, HttpSession session, Model model) {
        if(session.getAttribute("loginUser")==null) return "redirect:/login";
        try { model.addAttribute("result",service.check(file)); }
        catch(Exception e){ model.addAttribute("error",rootMessage(e)); }
        return "privacyCompliance";
    }

    private String rootMessage(Throwable e){Throwable x=e;while(x.getCause()!=null)x=x.getCause();return x.getMessage()==null?"检测失败":x.getMessage();}
}
