package com.cryptoanalyzer.report;

import com.cryptoanalyzer.analyzer.AnalysisResult;
import com.cryptoanalyzer.rules.RuleResult;

import java.util.List;

/**
 * 报告生成器接口 —— Report 层的统一契约。
 * <p>
 * 负责将 Analyzer 层和 Rules 层的结果格式化为可读输出，
 * 支持多种输出格式（控制台、HTML、JSON、Markdown 等）。
 * </p>
 */
public interface ReportGenerator {

    /**
     * 报告格式类型。
     */
    enum Format {
        CONSOLE, JSON, HTML, MARKDOWN, CSV
    }

    /**
     * 生成完整分析报告。
     *
     * @param analysisResults Analyzer 层产出的分析结果列表
     * @param ruleResults     Rules 层产出的规则检查结果列表
     * @return 格式化后的报告字符串
     */
    String generate(List<AnalysisResult> analysisResults, List<RuleResult> ruleResults);

    /**
     * 支持的报告格式。
     */
    Format getFormat();
}
