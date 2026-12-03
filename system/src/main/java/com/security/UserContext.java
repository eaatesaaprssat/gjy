package com.security;

import com.entity.SysUser;

/** Request-bound account identity. Business SQL fails closed without an authenticated owner. */
public final class UserContext {
    private static final ThreadLocal<SysUser> CURRENT = new ThreadLocal<>();
    private UserContext() {}
    public static void set(SysUser user) { CURRENT.set(user); }
    public static void clear() { CURRENT.remove(); }
    public static int ownerId() {
        SysUser user = CURRENT.get();
        if (user == null || user.getRoleType() != 4) throw new SecurityException("业务账户未登录");
        return user.getId();
    }
}
