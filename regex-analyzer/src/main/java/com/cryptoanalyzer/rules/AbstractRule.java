package com.cryptoanalyzer.rules;

import com.cryptoanalyzer.analyzer.model.CryptoResult;
import com.cryptoanalyzer.model.CodeMatch;
import com.cryptoanalyzer.model.FileScanResult;
import com.cryptoanalyzer.model.MatchCategory;
import com.cryptoanalyzer.util.SourceFileType;

import java.util.List;
import java.util.regex.Pattern;

/**
 * 规则抽象基类。
 * <p>提供通用的文本匹配、空结果构建等工具方法，各算法 Rule 继承此类。</p>
 */
public abstract class AbstractRule implements Rule {

    /** 对非安全问题返回 INFO 级别结果 */
    protected RuleResult info(FileScanResult file, CodeMatch match, String message) {
        return new RuleResult(getId(), getName(), RuleResult.Severity.INFO,
                message, file, match, "");
    }

    protected boolean isSourceFile(FileScanResult fileResult) {
        return SourceFileType.isSourceCode(fileResult.getFileExtension());
    }

    /** 构建风险结果 */
    protected RuleResult finding(FileScanResult file, CodeMatch match,
                                 RuleResult.Severity severity,
                                 String message, String recommendation) {
        return new RuleResult(getId(), getName(), severity, message, file, match, recommendation);
    }

    /** 检查文本是否匹配模式 */
    protected boolean matches(Pattern pattern, String text) {
        return text != null && pattern.matcher(text).find();
    }

    /** 检查文本是否包含关键字（忽略大小写） */
    protected boolean containsIgnoreCase(String text, String keyword) {
        return text != null && text.toLowerCase().contains(keyword.toLowerCase());
    }

    /** 合并匹配行与上下文作为检查文本 */
    protected String fullContext(FileScanResult file, CodeMatch match) {
        return match.getMatchedLine() + " " + match.getContext();
    }

    @Override
    public void onAnalysisComplete(com.cryptoanalyzer.analyzer.AnalysisResult analysisResult) {
        if (analysisResult instanceof CryptoResult cryptoResult) {
            onCryptoAnalysisComplete(cryptoResult);
        }
    }

    /** 子类可覆盖：基于完整 CryptoResult 做汇总分析 */
    protected void onCryptoAnalysisComplete(CryptoResult cryptoResult) {
        // 默认无操作
    }

    /** 构建基于 CryptoResult 全局分析的规则结果（无具体 CodeMatch 时使用） */
    protected RuleResult globalFinding(CryptoResult cryptoResult,
                                       RuleResult.Severity severity,
                                       String message, String recommendation) {
        FileScanResult file = cryptoResult.getScanResult().getMatchedFileResults().stream()
                .findFirst()
                .orElse(new FileScanResult(
                        cryptoResult.getScanResult().getProjectRoot(), "java", List.of(), 0));
        CodeMatch match = new CodeMatch(0, message, getId(), MatchCategory.KEYWORD, "global");
        return new RuleResult(getId(), getName(), severity, message, file, match, recommendation);
    }
}
