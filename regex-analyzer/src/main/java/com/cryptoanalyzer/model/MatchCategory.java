package com.cryptoanalyzer.model;

/**
 * 密码相关代码匹配的类别枚举。
 * <p>
 * 用于在 Scanner 层对初步发现的代码片段进行分类，
 * 便于后续 Analyzer 层和 Rules 层按类别进行专项分析。
 * </p>
 */
public enum MatchCategory {

    /** 变量或字段名包含密码相关关键字 */
    VARIABLE_OR_FIELD("变量/字段"),

    /** 方法名包含密码、加密、哈希等相关关键字 */
    METHOD("方法"),

    /** 类名或接口名与密码/加密相关 */
    CLASS_OR_INTERFACE("类/接口"),

    /** import 语句引入了加密或密码相关库 */
    IMPORT("导入语句"),

    /** 注解与密码、权限、加密相关 */
    ANNOTATION("注解"),

    /** 字符串字面量可能包含硬编码密码或密钥 */
    STRING_LITERAL("字符串字面量"),

    /** 方法调用涉及密码编码、加密、哈希等操作 */
    METHOD_CALL("方法调用"),

    /** 配置文件中的密码相关键值（properties/yml/xml） */
    CONFIG_ENTRY("配置项"),

    /** 正则/关键字匹配但未能精确分类的通用命中 */
    KEYWORD("关键字匹配");

    private final String displayName;

    MatchCategory(String displayName) {
        this.displayName = displayName;
    }

    public String getDisplayName() {
        return displayName;
    }
}
