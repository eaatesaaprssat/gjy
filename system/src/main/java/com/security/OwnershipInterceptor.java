package com.security;
import jakarta.servlet.http.*;
import org.springframework.web.servlet.HandlerInterceptor;
import org.springframework.jdbc.core.JdbcTemplate;
import javax.sql.DataSource;
import org.springframework.stereotype.Component;
import org.springframework.beans.factory.annotation.Autowired;

/** Reject all foreign record IDs before any file operations or batch writes. */
@Component
public class OwnershipInterceptor implements HandlerInterceptor {
    private final JdbcTemplate jdbc;
    @Autowired public OwnershipInterceptor(DataSource source) { jdbc=new JdbcTemplate(source); }
    @Override public boolean preHandle(HttpServletRequest request,HttpServletResponse response,Object handler)throws Exception {
        String path=request.getRequestURI().substring(request.getContextPath().length());
        String table=null, parameter="id";
        if(path.equals("/bizSystem/update") || path.equals("/bizSystem/delete") || path.equals("/bizSystem/append")) table="biz_system";
        if(path.equals("/evalTask/delete")) table="eval_task";
        if(path.equals("/evalTask/api/run") || path.equals("/evalTask/api/start") || path.equals("/evalTask/api/status") || path.equals("/evalReport/detail")) { table="eval_task";parameter="taskId"; }
        if(path.equals("/riskAlarm/handle") || path.equals("/riskAlarm/delete")) table="risk_alarm";
        if(path.equals("/riskAlarm/batchHandle") || path.equals("/riskAlarm/batchDelete")) {table="risk_alarm";parameter="ids";}
        if(table==null) return true;
        String value=request.getParameter(parameter);
        if(value==null || !value.matches("[0-9]+(,[0-9]+)*")) {response.sendError(400);return false;}
        for(String id:value.split(",")) {
            Integer count=jdbc.queryForObject("SELECT COUNT(*) FROM "+table+" WHERE id=? AND owner_id=?",Integer.class,id,UserContext.ownerId());
            if(count==null || count!=1) {response.sendError(404);return false;}
        }
        return true;
    }
}
