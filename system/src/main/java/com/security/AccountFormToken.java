package com.security;
import jakarta.servlet.http.HttpSession;
public final class AccountFormToken {
    private AccountFormToken() {}
    public static String get(HttpSession session) {
        synchronized (session) {
            String token = (String) session.getAttribute("accountFormToken");
            if (token == null) { token = java.util.UUID.randomUUID().toString(); session.setAttribute("accountFormToken", token); }
            return token;
        }
    }
    public static void verify(HttpSession session, String token) {
        if (token == null || !token.equals(session.getAttribute("accountFormToken"))) {
            throw new org.springframework.web.server.ResponseStatusException(org.springframework.http.HttpStatus.FORBIDDEN, "请刷新页面后重试");
        }
    }
}
