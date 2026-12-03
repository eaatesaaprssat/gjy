package com.cryptoanalyzer.model;

import java.util.Objects;

/**
 * 单条密码相关代码匹配结果
 * <p>
 * 表示在某个文件的特定行发现的可疑代码片段，
 * 是 Scanner 层输出的最小粒度单元，供 Analyzer 层进一步分析
 * </p>
 */
public class CodeMatch implements Comparable<CodeMatch> {

    /** 匹配所在行号（从 1 开始） */
    private final int lineNumber;

    /** 匹配所在列号（从 1 开始，可选） */
    private final int columnNumber;

    /** 匹配到的原始代码行内容 */
    private final String matchedLine;

    /** 触发匹配的关键字或模式 */
    private final String matchedKeyword;

    /** 匹配类别 */
    private final MatchCategory category;

    /** 额外上下文信息，如所属类名、方法名 */
    private final String context;

    public CodeMatch(int lineNumber, int columnNumber, String matchedLine,
                     String matchedKeyword, MatchCategory category, String context) {
        this.lineNumber = lineNumber;
        this.columnNumber = columnNumber;
        this.matchedLine = matchedLine;
        this.matchedKeyword = matchedKeyword;
        this.category = category;
        this.context = context != null ? context : "";
    }

    public CodeMatch(int lineNumber, String matchedLine, String matchedKeyword,
                     MatchCategory category) {
        this(lineNumber, 0, matchedLine, matchedKeyword, category, "");
    }

    /** 带 context、无列号的便捷构造 */
    public CodeMatch(int lineNumber, String matchedLine, String matchedKeyword,
                     MatchCategory category, String context) {
        this(lineNumber, 0, matchedLine, matchedKeyword, category, context);
    }

    /** 带列号、无 context 的便捷构造 */
    public CodeMatch(int lineNumber, int columnNumber, String matchedLine,
                     String matchedKeyword, MatchCategory category) {
        this(lineNumber, columnNumber, matchedLine, matchedKeyword, category, "");
    }

    public int getLineNumber() {
        return lineNumber;
    }

    public int getColumnNumber() {
        return columnNumber;
    }

    public String getMatchedLine() {
        return matchedLine;
    }

    public String getMatchedKeyword() {
        return matchedKeyword;
    }

    public MatchCategory getCategory() {
        return category;
    }

    public String getContext() {
        return context;
    }

    @Override
    public int compareTo(CodeMatch other) {
        int lineCompare = Integer.compare(this.lineNumber, other.lineNumber);
        if (lineCompare != 0) {
            return lineCompare;
        }
        return Integer.compare(this.columnNumber, other.columnNumber);
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        if (!(o instanceof CodeMatch that)) {
            return false;
        }
        return lineNumber == that.lineNumber
                && columnNumber == that.columnNumber
                && Objects.equals(matchedLine, that.matchedLine)
                && Objects.equals(matchedKeyword, that.matchedKeyword)
                && category == that.category;
    }

    @Override
    public int hashCode() {
        return Objects.hash(lineNumber, columnNumber, matchedLine, matchedKeyword, category);
    }

    @Override
    public String toString() {
        return String.format("[%s] L%d: %s (keyword=%s, context=%s)",
                category.getDisplayName(), lineNumber, matchedLine.trim(),
                matchedKeyword, context);
    }
}
