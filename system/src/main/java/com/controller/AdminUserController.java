package com.controller;
import org.springframework.stereotype.Controller;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.*;
import org.springframework.ui.Model;
import org.springframework.jdbc.core.JdbcTemplate;
import javax.sql.DataSource;

@Controller
public class AdminUserController {
    private final JdbcTemplate jdbc;
    @Autowired public AdminUserController(DataSource source) {jdbc=new JdbcTemplate(source);}
    private java.util.List<java.util.Map<String,Object>> rows(String sql, Object... args) {
        var result = jdbc.queryForList(sql, args);
        for (var row : result) row.replaceAll((key,value) ->
                value instanceof java.time.LocalDateTime time ? java.sql.Timestamp.valueOf(time) : value);
        return result;
    }
    @GetMapping("/admin/users")
    public String users(@RequestParam(defaultValue="") String q, Model model) {
        String search=q.length()>100?q.substring(0,100):q;
        model.addAttribute("q",search);
        model.addAttribute("summary",jdbc.queryForMap("SELECT COUNT(*) AS total, COUNT(CASE WHEN role_type=4 THEN 1 END) AS business, COUNT(CASE WHEN status=1 THEN 1 END) AS enabled FROM sys_user"));
        var users = rows("SELECT u.id,u.username,u.real_name,u.role_type,u.phone,u.email,u.status,u.create_time,u.last_login,"+
            "(SELECT COUNT(*) FROM biz_system b WHERE b.owner_id=u.id AND b.system_type=1) AS systems,"+
            "(SELECT COUNT(*) FROM eval_task t WHERE t.owner_id=u.id) AS tasks "+
            "FROM sys_user u WHERE ?='' OR LOCATE(?,u.username)>0 OR LOCATE(?,u.real_name)>0 ORDER BY u.id",search,search,search);
        model.addAttribute("groups", users.stream().collect(java.util.stream.Collectors.groupingBy(
                user -> ((Number) user.get("role_type")).intValue() == 1 ? "系统管理员" : "业务负责人",
                java.util.LinkedHashMap::new, java.util.stream.Collectors.toList())));
        return "adminUsers";
    }
    @GetMapping("/admin/users/detail")
    public String detail(@RequestParam int id, Model model, jakarta.servlet.http.HttpSession session) {
        var users=rows("SELECT id,username,real_name,role_type,phone,email,status,create_time,last_login FROM sys_user WHERE id=? AND role_type=4",id);
        if(users.isEmpty()) throw new org.springframework.web.server.ResponseStatusException(org.springframework.http.HttpStatus.NOT_FOUND);
        model.addAttribute("selectedUser",users.get(0));
        model.addAttribute("accountCsrf",com.security.AccountFormToken.get(session));
        model.addAttribute("systems",rows("SELECT id,system_name,system_type,create_time,is_demo FROM biz_system WHERE owner_id=? ORDER BY id",id));
        model.addAttribute("tasks",rows("SELECT t.id,t.create_time,b.system_name FROM eval_task t LEFT JOIN biz_system b ON b.id=t.system_id AND b.owner_id=t.owner_id WHERE t.owner_id=? ORDER BY t.id",id));
        return "adminUserDetail";
    }

    @PostMapping("/admin/users/status")
    public String status(@RequestParam int id, @RequestParam int status, @RequestParam int previousStatus,
            @RequestParam("_token") String token, jakarta.servlet.http.HttpSession session,
            org.springframework.web.servlet.mvc.support.RedirectAttributes redirect) {
        com.security.AccountFormToken.verify(session, token);
        if ((status != 0 && status != 1) || (previousStatus != 0 && previousStatus != 1))
            throw new org.springframework.web.server.ResponseStatusException(org.springframework.http.HttpStatus.BAD_REQUEST);
        int changed = jdbc.update("UPDATE sys_user SET status=? WHERE id=? AND role_type=4 AND status=?",status,id,previousStatus);
        redirect.addFlashAttribute("statusNotice",changed == 1 ? (status == 0 ? "账户已禁用" : "账户已启用") : "账户状态已变化，请刷新后重试");
        return "redirect:/admin/users/detail?id="+id;
    }
}
