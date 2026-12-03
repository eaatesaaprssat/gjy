package com.controller;
import com.entity.SysUser;
import com.service.UserService;
import com.service.DemoDataService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import jakarta.servlet.http.*;

@Controller
public class LoginRegisterController {
    @Autowired private UserService users;
    @Autowired private DemoDataService demos;
    private String home(SysUser user) { return "redirect:"+(user.getRoleType()==1?"/admin/users":"/dashboard"); }
    @GetMapping("/") public String index() { return "redirect:/login"; }
    @GetMapping("/login")
    public String login(HttpSession session) {
        SysUser user=(SysUser)session.getAttribute("loginUser");
        return user==null?"login":home(user);
    }
    @PostMapping("/login")
    public String login(@RequestParam(required=false) String username, @RequestParam(required=false) String password,
                        Model model, HttpServletRequest request) {
        SysUser user=users.loginCheck(username,password);
        if(user==null) { model.addAttribute("errorMsg","用户名或密码错误，或账号已停用");return "login"; }
        if(user.getRoleType()==4) demos.initialize(user.getId());
        request.getSession().invalidate();
        request.getSession(true).setAttribute("loginUser",user);
        return home(user);
    }
    @GetMapping("/register") public String register() { return "register"; }
    @PostMapping("/register")
    public String register(SysUser user, Model model, org.springframework.web.servlet.mvc.support.RedirectAttributes redirect) {
        try {
            users.registerUser(user);
            redirect.addFlashAttribute("registrationNotice","注册成功，请使用刚注册的业务负责人账号登录。");
            return "redirect:/login";
        }
        catch(IllegalArgumentException e) { model.addAttribute("regMsg",e.getMessage()); }
        return "register";
    }
    @GetMapping("/logout") public String logout(HttpSession session) { session.invalidate();return "redirect:/login"; }
}
