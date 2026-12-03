package com.cryptoanalyzer.rules.match;

/**
 * 单条匹配规则的判定结果。
 * <p>
 * UNKNOWN 表示静态分析无法确认，不能当作 PASS。
 * </p>
 */
public enum EvalVerdict {
    PASS,
    FAIL,
    UNKNOWN,
    SKIP
}
