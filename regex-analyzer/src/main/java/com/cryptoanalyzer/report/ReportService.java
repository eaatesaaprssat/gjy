package com.cryptoanalyzer.report;

import com.cryptoanalyzer.analyzer.AnalysisResult;
import com.cryptoanalyzer.analyzer.model.CryptoResult;
import com.cryptoanalyzer.rules.RuleResult;

import java.util.List;
import java.util.Map;

/**
 * 报告服务 —— Report 层入口。
 * <p>根据格式类型选择对应的 {@link ReportGenerator} 实现。</p>
 */
public class ReportService {

    private static final Map<ReportGenerator.Format, ReportGenerator> GENERATORS = Map.of(
            ReportGenerator.Format.CONSOLE, new ConsoleReportGenerator(),
            ReportGenerator.Format.JSON, new JsonReportGenerator(),
            ReportGenerator.Format.MARKDOWN, new MarkdownReportGenerator(),
            ReportGenerator.Format.HTML, new HtmlReportGenerator()
    );

    private final ReportGenerator generator;

    public ReportService(ReportGenerator.Format format) {
        this.generator = GENERATORS.getOrDefault(format, new ConsoleReportGenerator());
    }

    public ReportService(ReportGenerator generator) {
        this.generator = generator;
    }

    /**
     * 生成完整分析报告。
     */
    public String generate(CryptoResult cryptoResult, List<RuleResult> ruleResults) {
        return generator.generate(List.of(cryptoResult), ruleResults);
    }

    public ReportGenerator.Format getFormat() {
        return generator.getFormat();
    }

    /**
     * 根据格式名称解析（不区分大小写）。
     */
    public static ReportGenerator.Format parseFormat(String name) {
        if (name == null || name.isBlank()) {
            return ReportGenerator.Format.CONSOLE;
        }
        return switch (name.toLowerCase()) {
            case "json" -> ReportGenerator.Format.JSON;
            case "markdown", "md" -> ReportGenerator.Format.MARKDOWN;
            case "html" -> ReportGenerator.Format.HTML;
            default -> ReportGenerator.Format.CONSOLE;
        };
    }
}
