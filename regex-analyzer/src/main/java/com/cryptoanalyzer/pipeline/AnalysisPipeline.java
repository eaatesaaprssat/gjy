package com.cryptoanalyzer.pipeline;

import com.cryptoanalyzer.analyzer.CryptoAnalyzer;
import com.cryptoanalyzer.analyzer.model.CryptoResult;
import com.cryptoanalyzer.config.ScannerConfig;
import com.cryptoanalyzer.model.ProjectScanResult;
import com.cryptoanalyzer.report.ReportGenerator;
import com.cryptoanalyzer.report.ReportService;
import com.cryptoanalyzer.rules.RuleEngine;
import com.cryptoanalyzer.rules.RuleResult;
import com.cryptoanalyzer.rules.match.MatchEvalResult;
import com.cryptoanalyzer.rules.match.MatchRuleDef;
import com.cryptoanalyzer.rules.match.RuleBasedEvaluator;
import com.cryptoanalyzer.scanner.ProjectScanner;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * 分析流水线 —— 串联 Scanner → Analyzer → Rules → Report 四层。
 * <p>
 * 对外提供单一入口，完成从项目目录到最终报告的全流程。
 * </p>
 *
 * <pre>{@code
 * AnalysisPipeline pipeline = AnalysisPipeline.builder()
 *         .reportFormat(ReportGenerator.Format.MARKDOWN)
 *         .build();
 *
 * PipelineResult result = pipeline.run(Paths.get("D:/projects/ruoyi"));
 * System.out.println(result.getReport());
 * }</pre>
 */
public class AnalysisPipeline {

    private static final Logger log = LoggerFactory.getLogger(AnalysisPipeline.class);

    private final ProjectScanner projectScanner;
    private final CryptoAnalyzer cryptoAnalyzer;
    private final RuleEngine ruleEngine;
    private final ReportService reportService;
    private final List<MatchRuleDef> matchRules;
    private final boolean importantRulesFirst;

    private AnalysisPipeline(ScannerConfig scannerConfig,
                               ReportGenerator.Format reportFormat,
                               List<MatchRuleDef> matchRules,
                               boolean importantRulesFirst) {
        this.projectScanner = new ProjectScanner(scannerConfig);
        this.cryptoAnalyzer = new CryptoAnalyzer();
        this.ruleEngine = new RuleEngine();
        this.reportService = new ReportService(reportFormat);
        this.matchRules = matchRules == null ? List.of() : List.copyOf(matchRules);
        this.importantRulesFirst = importantRulesFirst;
    }

    /**
     * 执行完整分析流水线。
     *
     * @param projectRoot 业务系统根目录
     * @return 包含扫描、分析、规则、报告的全量结果
     */
    public PipelineResult run(Path projectRoot) {
        log.info("========== 开始 CryptoAnalyzer 全流程分析 ==========");

        // 1. Scanner 层：发现密码相关代码
        ProjectScanResult scanResult = projectScanner.scan(projectRoot);
        log.info("[Scanner] 扫描完成: {} 文件, {} 命中",
                scanResult.getTotalFileCount(), scanResult.getMatchedFileCount());

        // 2. Analyzer 层：深度分析，生成 CryptoResult
        CryptoResult cryptoResult = cryptoAnalyzer.analyze(scanResult);
        log.info("[Analyzer] 分析完成: {}", cryptoResult);

        // 3. Rules 层：优先按外部匹配规则测评，再补充内置插件规则
        List<MatchEvalResult> matchResults = List.of();
        List<RuleResult> ruleResults = new ArrayList<>();
        if (!matchRules.isEmpty()) {
            matchResults = new RuleBasedEvaluator(matchRules, importantRulesFirst).evaluate(scanResult);
            matchResults.stream().map(MatchEvalResult::toRuleResult).forEach(ruleResults::add);
            log.info("[Rules] 匹配规则测评完成: {} 条", matchResults.size());
        } else {
            ruleResults.addAll(ruleEngine.execute(cryptoResult));
            log.info("[Rules] 未注入匹配规则，回退内置插件规则: {} 条结果", ruleResults.size());
        }

        // 4. Report 层：生成报告
        String report = reportService.generate(cryptoResult, ruleResults);
        log.info("[Report] 报告生成完成 ({} 字符)", report.length());

        log.info("========== CryptoAnalyzer 全流程分析结束 ==========");
        return new PipelineResult(scanResult, cryptoResult, ruleResults, report, matchResults);
    }

    public PipelineResult run(String projectRootPath) {
        return run(Path.of(projectRootPath));
    }

    public static Builder builder() {
        return new Builder();
    }

    public static class Builder {
        private ScannerConfig scannerConfig = ScannerConfig.builder().build();
        private ReportGenerator.Format reportFormat = ReportGenerator.Format.CONSOLE;
        private List<MatchRuleDef> matchRules = List.of();
        private boolean importantRulesFirst = true;

        public Builder scannerConfig(ScannerConfig config) {
            this.scannerConfig = config;
            return this;
        }

        public Builder reportFormat(ReportGenerator.Format format) {
            this.reportFormat = format;
            return this;
        }

        /**
         * 注入数据库匹配规则。传入后测评以规则为主，不再依赖内置算法插件。
         */
        public Builder matchRules(List<MatchRuleDef> matchRules) {
            this.matchRules = matchRules;
            return this;
        }

        /**
         * 是否先执行 DENY / 弱算法 / 硬编码 / 弱随机等重要规则。
         */
        public Builder importantRulesFirst(boolean importantRulesFirst) {
            this.importantRulesFirst = importantRulesFirst;
            return this;
        }

        public AnalysisPipeline build() {
            return new AnalysisPipeline(scannerConfig, reportFormat, matchRules, importantRulesFirst);
        }
    }
}
