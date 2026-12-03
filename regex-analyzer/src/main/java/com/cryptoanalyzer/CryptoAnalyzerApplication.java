package com.cryptoanalyzer;

import com.cryptoanalyzer.config.ScannerConfig;
import com.cryptoanalyzer.pipeline.AnalysisPipeline;
import com.cryptoanalyzer.pipeline.PipelineResult;
import com.cryptoanalyzer.report.ReportGenerator;
import com.cryptoanalyzer.report.ReportService;

import java.nio.file.Files;
import java.nio.file.Path;

/**
 * CryptoAnalyzer 应用程序入口。
 * <p>
 * 命令行用法：
 * <pre>
 *   java -jar crypto-analyzer.jar &lt;项目根目录&gt; [报告格式]
 * </pre>
 * 报告格式：console（默认）、json、markdown、html
 * </p>
 */
public class CryptoAnalyzerApplication {

    public static void main(String[] args) {
        if (args.length < 1) {
            printUsage();
            System.exit(1);
        }

        String projectPath = args[0];
        ReportGenerator.Format format = ReportService.parseFormat(
                args.length > 1 ? args[1] : "console");

        ScannerConfig config = ScannerConfig.builder()
                .enableAstScan(true)
                .scanConfigFiles(true)
                .build();

        AnalysisPipeline pipeline = AnalysisPipeline.builder()
                .scannerConfig(config)
                .reportFormat(format)
                .build();

        PipelineResult result = pipeline.run(projectPath);
        System.out.println(result.getReport());

        // 可选：将 HTML/Markdown 报告写入文件
        if (format == ReportGenerator.Format.HTML || format == ReportGenerator.Format.MARKDOWN) {
            writeReportToFile(result.getReport(), projectPath, format);
        }

        // 存在 CRITICAL/HIGH 问题时以非零退出码退出
        long criticalOrHigh = result.getRuleResults().stream()
                .filter(r -> r.getSeverity() == com.cryptoanalyzer.rules.RuleResult.Severity.CRITICAL
                        || r.getSeverity() == com.cryptoanalyzer.rules.RuleResult.Severity.HIGH)
                .count();
        if (criticalOrHigh > 0) {
            System.exit(2);
        }
    }

    private static void writeReportToFile(String report, String projectPath,
                                          ReportGenerator.Format format) {
        try {
            String ext = format == ReportGenerator.Format.HTML ? "html" : "md";
            Path outFile = Path.of(projectPath).toAbsolutePath().getParent()
                    .resolve("crypto-analyzer-report." + ext);
            Files.writeString(outFile, report);
            System.err.println("报告已写入: " + outFile);
        } catch (Exception e) {
            System.err.println("写入报告文件失败: " + e.getMessage());
        }
    }

    private static void printUsage() {
        System.out.println("用法: java -jar crypto-analyzer.jar <项目根目录> [报告格式]");
        System.out.println();
        System.out.println("报告格式: console | json | markdown | html  (默认 console)");
        System.out.println();
        System.out.println("示例:");
        System.out.println("  java -jar crypto-analyzer.jar D:/projects/jeecg-boot");
        System.out.println("  java -jar crypto-analyzer.jar D:/projects/ruoyi-vue-pro markdown");
        System.out.println("  java -jar crypto-analyzer.jar D:/projects/my-app html");
    }
}
