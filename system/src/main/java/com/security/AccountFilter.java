package com.security;

import com.entity.SysUser;
import com.mapper.SysUserMapper;
import jakarta.servlet.*;
import jakarta.servlet.http.*;
import org.springframework.web.context.support.WebApplicationContextUtils;

/** Authentication, role routing and request lifecycle for all controller endpoints. */
public class AccountFilter implements Filter {
    @Override
    public void doFilter(ServletRequest input, ServletResponse output, FilterChain chain)
            throws java.io.IOException, ServletException {
        var request = (HttpServletRequest)input;
        var response = (HttpServletResponse)output;
        String path = request.getRequestURI().substring(request.getContextPath().length());
        if (path.equals("/login") || path.equals("/register") || path.startsWith("/assets/")) {
            chain.doFilter(input, output);
            return;
        }
        var session = request.getSession(false);
        SysUser user = session == null ? null : (SysUser)session.getAttribute("loginUser");
        if (user == null) { response.sendRedirect(request.getContextPath()+"/login"); return; }
        var app = ((org.springframework.web.context.WebApplicationContext)request.getServletContext().getAttribute(org.springframework.web.servlet.FrameworkServlet.SERVLET_CONTEXT_PREFIX+"springmvc"));
        var mapper = app.getBean(SysUserMapper.class);
        SysUser current = mapper.selectAccountById(user.getId());
        if (current == null || current.getStatus() != 1 || !current.getRoleType().equals(user.getRoleType())) {
            session.invalidate();
            response.sendRedirect(request.getContextPath()+"/login"); return;
        }
        boolean admin = current.getRoleType() == 1;
        String version = Passwords.version(current.getPassword());
        if (user.getCredentialVersion() != null && !version.equals(user.getCredentialVersion())) {
            session.invalidate();
            response.sendRedirect(request.getContextPath()+"/login"); return;
        }
        current.setCredentialVersion(version);
        current.setPassword(null);
        session.setAttribute("loginUser", current);
        if (path.equals("/logout")) { chain.doFilter(input, output); return; }
        if (admin && !path.startsWith("/admin")) {
            response.sendRedirect(request.getContextPath()+"/admin/users"); return;
        }
        if (!admin && (path.startsWith("/admin") ||
                (path.startsWith("/standardRule/") && (!request.getMethod().equals("GET") || path.endsWith("/delete"))))) {
            response.sendError(403); return;
        }
        UserContext.set(current);
        try { chain.doFilter(input, output); }
        finally { UserContext.clear(); }
    }
}
