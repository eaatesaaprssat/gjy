package com.cryptoanalyzer.analyzer.model;

/**
 * 业务场景枚举。
 * <p>用于标识密码/加密代码所处的业务上下文。</p>
 */
public enum BusinessScenario {

    LOGIN("登录", "login", "signin", "signIn", "authenticate", "auth"),
    REGISTER("注册", "register", "signup", "signUp", "createUser"),
    TOKEN("Token/会话", "token", "jwt", "refreshToken", "accessToken", "bearer"),
    ENCRYPTION("加解密", "encrypt", "decrypt", "cipher", "encode", "decode", "crypt"),
    PASSWORD_RESET("密码重置", "resetPassword", "forgetPassword", "changePassword"),
    OTHER("其他");

    private final String displayName;
    private final String[] keywords;

    BusinessScenario(String displayName, String... keywords) {
        this.displayName = displayName;
        this.keywords = keywords;
    }

    public String getDisplayName() {
        return displayName;
    }

    public String[] getKeywords() {
        return keywords;
    }

    /**
     * 根据方法名或类名推断业务场景。
     */
    public static BusinessScenario inferFromName(String name) {
        if (name == null || name.isEmpty()) {
            return OTHER;
        }
        String lower = name.toLowerCase();
        for (BusinessScenario scenario : values()) {
            if (scenario == OTHER) {
                continue;
            }
            for (String keyword : scenario.keywords) {
                if (lower.contains(keyword.toLowerCase())) {
                    return scenario;
                }
            }
        }
        return OTHER;
    }
}
