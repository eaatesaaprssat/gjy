package com.controller;
import com.entity.SysUser;
import com.mapper.SysUserMapper;
import com.security.AccountFormToken;
import com.security.Passwords;
import jakarta.servlet.http.HttpSession;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

@Controller
public class AccountSettingsController {
    @Autowired private SysUserMapper users;
    private String settings(SysUser user) { return user.getRoleType() == 1 ? "/admin/settings" : "/systemManagement"; }

    @GetMapping({"/admin/settings", "/systemManagement"})
    public String page(HttpSession session, Model model) {
        SysUser user = (SysUser) session.getAttribute("loginUser");
        model.addAttribute("account", user);
        model.addAttribute("settingsPath", settings(user));
        model.addAttribute("accountCsrf", AccountFormToken.get(session));
        model.addAttribute("activeNav", user.getRoleType() == 1 ? "settings" : "systemManagement");
        return "accountSettings";
    }

    @PostMapping({"/admin/settings/profile", "/systemManagement/profile"})
    public String profile(@RequestParam String realName, @RequestParam(defaultValue="") String phone,
            @RequestParam(defaultValue="") String email, @RequestParam("_token") String token,
            HttpSession session, RedirectAttributes redirect) {
        AccountFormToken.verify(session, token);
        SysUser user = (SysUser) session.getAttribute("loginUser");
        if (user.getRoleType() == 1) realName = user.getRealName();
        realName = realName.trim(); phone = phone.trim(); email = email.trim();
        if (realName.isEmpty() || realName.length() > 30 || phone.length() > 20 || email.length() > 100
                || (!email.isEmpty() && !email.matches("[^\\s@]+@[^\\s@]+\\.[^\\s@]+"))) {
            redirect.addFlashAttribute("settingsError", "请填写 1 至 30 字的姓名、有效邮箱及不超过 20 位的联系电话");
        } else {
            if (users.updateProfile(user.getId(), realName, phone, email) != 1) throw new IllegalStateException("账户状态已变化，请重新登录");
            redirect.addFlashAttribute("settingsNotice", "个人资料已保存");
        }
        return "redirect:" + settings(user);
    }

    @PostMapping({"/admin/settings/password", "/systemManagement/password"})
    public String password(@RequestParam String currentPassword, @RequestParam String newPassword,
            @RequestParam String confirmPassword, @RequestParam("_token") String token,
            HttpSession session, RedirectAttributes redirect) {
        AccountFormToken.verify(session, token);
        SysUser user = (SysUser) session.getAttribute("loginUser");
        try {
            changePassword(user, currentPassword, newPassword, confirmPassword);
        } catch (IllegalArgumentException e) {
            redirect.addFlashAttribute("settingsError", e.getMessage());
            return "redirect:" + settings(user);
        }
        session.invalidate();
        redirect.addFlashAttribute("registrationNotice", "密码修改成功，请使用新密码重新登录。");
        return "redirect:/login";
    }

    @ResponseBody
    @PostMapping({"/admin/settings/password/api", "/systemManagement/password/api"})
    public java.util.Map<String, Object> passwordApi(@RequestParam String currentPassword,
            @RequestParam String newPassword, @RequestParam String confirmPassword,
            @RequestParam("_token") String token, HttpSession session) {
        AccountFormToken.verify(session, token);
        SysUser user = (SysUser) session.getAttribute("loginUser");
        try {
            changePassword(user, currentPassword, newPassword, confirmPassword);
        } catch (IllegalArgumentException e) {
            return java.util.Map.of("success", false, "msg", e.getMessage());
        }
        session.invalidate();
        return java.util.Map.of("success", true, "msg", "修改成功，请重新登录");
    }

    private void changePassword(SysUser user, String currentPassword, String newPassword, String confirmPassword) {
        if (user.getRoleType() == 1) Passwords.validateStrength(newPassword);
        else Passwords.validateUserStrength(newPassword);
        if (!newPassword.equals(confirmPassword)) throw new IllegalArgumentException("两次输入的新密码不一致");
        SysUser stored = users.selectAccountById(user.getId());
        if (stored == null || !Passwords.matches(currentPassword, stored.getPassword())) throw new IllegalArgumentException("当前密码不正确");
        if (users.updatePassword(user.getId(), stored.getPassword(), Passwords.hash(newPassword)) != 1) throw new IllegalArgumentException("账户状态或密码已变化，请重新登录后重试");
    }
}
