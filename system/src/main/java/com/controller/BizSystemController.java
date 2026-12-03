package com.controller;
import com.entity.BizSystem;
import com.service.BizSystemService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.multipart.MultipartFile;
import jakarta.servlet.http.HttpSession;
import java.util.List;

@Controller
public class BizSystemController {
    @org.springframework.web.bind.annotation.InitBinder
    public void bind(org.springframework.web.bind.WebDataBinder binder) {
        binder.setAllowedFields("id","systemName","systemType");
    }

    @Autowired
    private BizSystemService bizSystemService;

    // 跳转业务系统管理页面
    @GetMapping("/bizSystem")
    public String toBizSystem(Model model, HttpSession session, jakarta.servlet.http.HttpServletRequest request) {
        if(session.getAttribute("loginUser") == null){
            return "redirect:/login";
        }
        List<BizSystem> list = bizSystemService.getAllSystem();
        String keyword = request.getParameter("systemName");
        keyword = keyword == null ? "" : keyword.trim();
        model.addAttribute("systemNameQuery", keyword);
        model.addAttribute("systemList", list);
        int parts = uploadPartLimit(request.getLocalPort());
        model.addAttribute("addFileLimit", parts < 0 ? -1 : Math.max(0, parts - 2));
        model.addAttribute("editFileLimit", parts < 0 ? -1 : Math.max(0, parts - 4));
        return "bizSystem";
    }

    private int uploadPartLimit(int port) {
        try {
            var server = java.lang.management.ManagementFactory.getPlatformMBeanServer();
            var name = new javax.management.ObjectName("Catalina:type=Connector,port=" + port);
            int parts = ((Number) server.getAttribute(name, "maxPartCount")).intValue();
            int parameters = ((Number) server.getAttribute(name, "maxParameterCount")).intValue();
            return parts < 0 ? parameters : parameters < 0 ? parts : Math.min(parts, parameters);
        } catch (Exception e) {
            return 50;
        }
    }

    @org.springframework.web.bind.annotation.ResponseBody
    @GetMapping("/bizSystem/api/name-exists")
    public java.util.Map<String, Boolean> nameExists(@RequestParam String name, @RequestParam Integer type,
            @RequestParam(required = false) Integer id) {
        return java.util.Map.of("exists", bizSystemService.nameExists(name, type, id));
    }

    // 新增业务系统提交
    @PostMapping("/bizSystem/add")
    public String addSystem(BizSystem bizSystem,
                            @RequestParam(value = "codeFiles", required = false) MultipartFile[] codeFiles,
                            org.springframework.web.servlet.mvc.support.RedirectAttributes model) {
        try {
            int rows = bizSystemService.addSystem(bizSystem, codeFiles);
            if(rows > 0){
                model.addFlashAttribute("msg", "新增业务系统成功");
            }else{
                model.addFlashAttribute("msg", "新增失败，数据写入异常");
            }
        } catch (Exception e) {
            e.printStackTrace();
            model.addFlashAttribute("msg", "新增失败：" + e.getMessage());
        }
        return "redirect:/bizSystem";
    }

    // 编辑业务系统提交
    @PostMapping("/bizSystem/update")
    public String updateSystem(BizSystem bizSystem,
                               @RequestParam(value = "codeFiles", required = false) MultipartFile[] codeFiles,
                               @RequestParam("oldAccessStatus") Integer oldAccessStatus,
                               org.springframework.web.servlet.mvc.support.RedirectAttributes model) {
        try {
            int rows = bizSystemService.editSystem(bizSystem, codeFiles, oldAccessStatus);
            if(rows > 0){
                model.addFlashAttribute("msg", "编辑业务系统成功");
            }else{
                model.addFlashAttribute("msg", "编辑失败，数据更新异常");
            }
        } catch (Exception e) {
            e.printStackTrace();
            model.addFlashAttribute("msg", "编辑失败：" + e.getMessage());
        }
        return "redirect:/bizSystem";
    }

    // 删除业务系统
    @PostMapping("/bizSystem/delete")
    public String deleteSystem(@RequestParam("id") Integer id, org.springframework.web.servlet.mvc.support.RedirectAttributes redirect) {
        try {
            bizSystemService.deleteSystem(id);
            redirect.addFlashAttribute("msg", "系统及其关联测评任务已删除");
        } catch (Exception e) {
            redirect.addFlashAttribute("msg", "删除失败：" + e.getMessage());
        }
        return "redirect:/bizSystem";
    }
}
