package com.service;

import com.entity.RiskAlarm;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.io.InputStream;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

/** Runs the Java Joern security-flow rules in addition to the Java CrySL scan. */
@Service
public class JavaSecurityFlowAnalysisService {
    private static final Logger log = LoggerFactory.getLogger(JavaSecurityFlowAnalysisService.class);
    private static final Properties SETTINGS = loadSettings();
    private final ObjectMapper mapper = new ObjectMapper();

    public JavaSecurityFlowAnalysisResult analyze(Path codePath, Integer taskId) {
        return analyze(codePath, taskId, null);
    }

    public JavaSecurityFlowAnalysisResult analyze(Path codePath, Integer taskId, Path catalog) {
        long serviceStarted = System.nanoTime();
        if (!enabled()) return JavaSecurityFlowAnalysisResult.skipped("Java安全流分析已关闭");
        if (!containsJava(codePath)) return JavaSecurityFlowAnalysisResult.skipped("未发现Java源文件");
        Path script = locateScript();
        if (script == null) return JavaSecurityFlowAnalysisResult.failed("找不到java-analyzer/analyzer.py");
        String python = setting("crypto.java.flow.python.executable", "CRYPTO_JAVA_FLOW_PYTHON", "python");
        String joern = setting("crypto.joern.home", "CRYPTO_JOERN_HOME", "");
        if (joern.isBlank()) {
            Path discovered = locateJoern(script);
            if (discovered != null) joern = discovered.toString();
        }
        if (joern.isBlank()) return JavaSecurityFlowAnalysisResult.failed("Java安全流分析需要Joern，但未找到joern-cli");
        int timeout = positiveInt(setting("crypto.java.flow.cpg.timeout.seconds", "CRYPTO_JAVA_FLOW_TIMEOUT", "600"), 600);
        Path runDir;
        try {
            String configuredWorkRoot = setting("crypto.java.flow.work.dir", "CRYPTO_JAVA_FLOW_WORK_DIR", "");
            Path workRoot = configuredWorkRoot.isBlank()
                    ? Paths.get(System.getProperty("java.io.tmpdir"))
                    : Paths.get(configuredWorkRoot).toAbsolutePath().normalize();
            runDir = Files.createDirectories(workRoot.resolve("java-security-flow")
                    .resolve("task-" + taskId + "-" + System.currentTimeMillis()));
        } catch (IOException e) {
            return JavaSecurityFlowAnalysisResult.failed("创建Java安全流目录失败：" + e.getMessage());
        }
        Path output = runDir.resolve("java-security-flow.json");
        Path processLog = runDir.resolve("java-security-flow.log");
        List<String> command = new ArrayList<>(List.of(python, script.toString(), "--project", codePath.toString(),
                "--output", output.toString(), "--joern-home", joern, "--cpg-work-dir",
                runDir.resolve("joern-java-cpg").toString(), "--cpg-timeout", String.valueOf(timeout)));
        try {
            ProcessBuilder builder = new ProcessBuilder(command).directory(script.getParent().toFile())
                    .redirectErrorStream(true).redirectOutput(processLog.toFile());
            if (catalog != null) builder.environment().put("CRYPTO_SENSITIVE_CATALOG", catalog.toString());
            for (String option : List.of("JAVA_OPTS", "CATALINA_OPTS", "JPDA_OPTS", "JDK_JAVA_OPTIONS",
                    "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JOERN_CLI_OPTS")) builder.environment().remove(option);
            String javaHome = setting("crypto.joern.java.home", "CRYPTO_JOERN_JAVA_HOME", "");
            if (!javaHome.isBlank()) builder.environment().put("CRYPTO_JOERN_JAVA_HOME", javaHome);
            builder.environment().put("CRYPTO_JOERN_QUERY_XMX",
                    setting("crypto.joern.query.xmx", "CRYPTO_JOERN_QUERY_XMX", "1536m"));
            builder.environment().put("CRYPTO_JOERN_JAVA_PARSE_XMX",
                    setting("crypto.joern.java.parse.xmx", "CRYPTO_JOERN_JAVA_PARSE_XMX", "2048m"));
            builder.environment().put("CRYPTO_JOERN_DDG_MAX_METHODS",
                    setting("crypto.joern.ddg.max.methods", "CRYPTO_JOERN_DDG_MAX_METHODS", "2500"));
            Process process = builder.start();
            if (!process.waitFor(timeout * 2L + 180L, TimeUnit.SECONDS)) {
                process.destroyForcibly();
                return failedWithLog("Java安全流分析超时", processLog, output);
            }
            if (process.exitValue() != 0 || !Files.isRegularFile(output)) {
                return failedWithLog("Java安全流进程失败，退出码" + process.exitValue(), processLog, output);
            }
            JavaSecurityFlowAnalysisResult result = mapper.readValue(
                    Files.readString(output, StandardCharsets.UTF_8), JavaSecurityFlowAnalysisResult.class);
            result.getTimings().put("javaServiceWallSeconds", elapsedSeconds(serviceStarted));
            result.setResultFile(output.toString());
            result.setProcessLog(processLog.toString());
            return result;
        } catch (IOException e) {
            return failedWithLog("无法启动Java安全流分析器：" + e.getMessage(), processLog, output);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return JavaSecurityFlowAnalysisResult.failed("Java安全流分析被中断");
        }
    }

    private JavaSecurityFlowAnalysisResult failedWithLog(String reason, Path processLog, Path output) {
        StringBuilder message = new StringBuilder(reason);
        if (Files.isRegularFile(processLog)) {
            try {
                List<String> lines = Files.readAllLines(processLog, StandardCharsets.UTF_8);
                int start = Math.max(0, lines.size() - 12);
                String tail = String.join(" | ", lines.subList(start, lines.size())).trim();
                if (!tail.isBlank()) message.append("；日志末尾：").append(tail);
            } catch (IOException ignored) { }
            message.append("；日志：").append(processLog.toAbsolutePath());
        }
        JavaSecurityFlowAnalysisResult result = JavaSecurityFlowAnalysisResult.failed(message.toString());
        result.setProcessLog(processLog.toAbsolutePath().toString());
        if (Files.isRegularFile(output)) result.setResultFile(output.toAbsolutePath().toString());
        return result;
    }

    public Map<String, Object> buildSummary(JavaSecurityFlowAnalysisResult result) {
        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("javaSecurityFlowStatus", result == null ? "FAILED" : result.getStatus());
        summary.put("javaSecurityFlowFiles", result == null ? 0 : result.getFilesScanned());
        summary.put("javaSecurityFlowFindingCount", result == null ? 0 : result.getFindingCount());
        summary.put("javaSecurityFlowRuleCount", result == null ? 0 : result.getSemanticRuleCount());
        summary.put("javaSecurityFlowCpgStatus", result == null ? "SKIPPED" : result.getCpgStatus());
        summary.put("javaSecurityFlowStats", result == null ? Map.of() : result.getProtocolStats());
        summary.put("javaSecurityFlowTimings", result == null ? Map.of() : result.getTimings());
        summary.put("javaSecurityFlowMessage", result == null ? "未返回结果" : result.getMessage());
        return summary;
    }

    public List<RiskAlarm> toRiskAlarms(JavaSecurityFlowAnalysisResult result, Integer systemId, Integer taskId) {
        List<RiskAlarm> risks = new ArrayList<>();
        if (result == null || result.getFindings() == null) return risks;
        for (CppCryptoAnalysisResult.Finding finding : result.getFindings()) {
            RiskAlarm risk = new RiskAlarm();
            risk.setSystemId(systemId); risk.setTaskId(taskId); risk.setRiskType(riskType(finding));
            risk.setRiskLevel(riskLevel(finding.getSeverity())); risk.setHandleStatus(0); risk.setCreateTime(new Date());
            risk.setRiskDesc(brief("[Java安全流][" + finding.getRuleId() + "] " + finding.getTitle() + "："
                    + finding.getMessage() + " [" + finding.getFile() + ":" + finding.getLine() + "]；要求："
                    + finding.getExpected() + "；建议：" + finding.getRecommendation(), 1200));
            risks.add(risk);
        }
        return risks;
    }

    public String toMarkdown(JavaSecurityFlowAnalysisResult result) {
        StringBuilder out = new StringBuilder("\n\n---\n\n# Java 数据存储、传输与身份鉴别安全流分析\n\n");
        if (result == null) return out.append("分析器未返回结果。\n").toString();
        out.append("- **状态**：").append(safe(result.getStatus())).append("\n")
                .append("- **Joern CPG**：").append(safe(result.getCpgStatus())).append("\n")
                .append("- **命中规则文件**：").append(result.getFilesScanned()).append("\n")
                .append("- **执行规则**：").append(result.getSemanticRuleCount()).append("\n")
                .append("- **发现问题**：").append(result.getFindingCount()).append("\n");
        if (result.getTimings() != null && !result.getTimings().isEmpty()) {
            out.append("- **阶段耗时（秒）**：总计=")
                    .append(result.getTimings().getOrDefault("javaServiceWallSeconds", 0.0))
                    .append("，Joern构图=").append(result.getTimings().getOrDefault("joernParseSeconds", 0.0))
                    .append("，CPG查询=").append(result.getTimings().getOrDefault("joernQuerySeconds", 0.0))
                    .append("，安全流=").append(result.getTimings().getOrDefault("securityFlowAnalysisSeconds", 0.0))
                    .append("\n");
        }
        out.append("\n");
        if (result.getFindings() != null) for (CppCryptoAnalysisResult.Finding finding : result.getFindings()) {
            out.append("## ").append(safe(finding.getTitle())).append("\n\n")
                    .append("- **规则**：`").append(safe(finding.getRuleId())).append("`\n")
                    .append("- **等级**：").append(safe(finding.getSeverity())).append("\n")
                    .append("- **位置**：`").append(safe(finding.getFile())).append(":").append(finding.getLine()).append("`\n")
                    .append("- **问题**：").append(safe(finding.getMessage())).append("\n")
                    .append("- **要求**：").append(safe(finding.getExpected())).append("\n")
                    .append("- **修复建议**：").append(safe(finding.getRecommendation())).append("\n\n");
        }
        return out.toString();
    }

    private Path locateScript() {
        String configured = setting("crypto.java.flow.analyzer.script", "CRYPTO_JAVA_FLOW_ANALYZER_SCRIPT", "");
        if (!configured.isBlank() && Files.isRegularFile(Paths.get(configured))) return Paths.get(configured).toAbsolutePath();
        LinkedHashSet<Path> roots = new LinkedHashSet<>();
        roots.add(Paths.get(System.getProperty("user.dir")).toAbsolutePath());
        try { roots.add(Paths.get(getClass().getProtectionDomain().getCodeSource().getLocation().toURI()).toAbsolutePath()); }
        catch (URISyntaxException | RuntimeException ignored) { }
        for (Path root : roots) for (Path base = root; base != null; base = base.getParent()) {
            for (Path candidate : List.of(base.resolve("java-analyzer/analyzer.py"),
                    base.resolve("WEB-INF/java-analyzer/analyzer.py"), base.resolve("crypto/java-analyzer/analyzer.py")))
                if (Files.isRegularFile(candidate)) return candidate.normalize();
        }
        return null;
    }

    private Path locateJoern(Path script) {
        for (Path base = script.getParent(); base != null; base = base.getParent()) {
            for (Path candidate : List.of(base.resolve("joern/joern-cli"), base.resolve("../joern/joern-cli").normalize()))
                if (Files.isRegularFile(candidate.resolve("joern.bat")) && Files.isRegularFile(candidate.resolve("joern-parse.bat"))) return candidate;
        }
        return null;
    }

    private boolean containsJava(Path root) {
        try (Stream<Path> paths = Files.walk(root)) { return paths.anyMatch(p -> Files.isRegularFile(p) && p.toString().endsWith(".java")); }
        catch (IOException e) { log.warn("检查Java源文件失败：{}", e.getMessage()); return false; }
    }

    private static boolean enabled() { return Boolean.parseBoolean(setting("crypto.java.flow.enabled", "CRYPTO_JAVA_FLOW_ENABLED", "true")); }
    static String setting(String property, String environment, String fallback) {
        String value = System.getProperty(property);
        if (value == null || value.isBlank()) value = System.getenv(environment);
        if (value == null || value.isBlank()) value = SETTINGS.getProperty(property);
        return value == null || value.isBlank() ? fallback : value.trim();
    }
    private static Properties loadSettings() {
        Properties properties = new Properties();
        try (InputStream stream = JavaSecurityFlowAnalysisService.class.getClassLoader().getResourceAsStream("crypto-runtime.properties")) {
            if (stream != null) properties.load(stream);
        } catch (IOException e) { log.warn("读取运行配置失败：{}", e.getMessage()); }
        return properties;
    }
    private static int positiveInt(String value, int fallback) { try { int n = Integer.parseInt(value); return n > 0 ? n : fallback; } catch (NumberFormatException e) { return fallback; } }
    private static int riskLevel(String severity) { return severity != null && (severity.equalsIgnoreCase("HIGH") || severity.equalsIgnoreCase("CRITICAL")) ? 1 : severity != null && severity.equalsIgnoreCase("MEDIUM") ? 2 : 3; }
    private static int riskType(CppCryptoAnalysisResult.Finding finding) {
        String id = finding.getRuleId() == null ? "" : finding.getRuleId().toUpperCase();
        if (id.contains("AUTH") || id.startsWith("GOV-AC-")) return 5;
        if (id.contains("TRANSPORT")) return 3;
        return 2;
    }
    private static String safe(String value) { return value == null ? "" : value.replace("`", "\\`").replace("\r", " ").replace("\n", " "); }
    private static String brief(String value, int max) { String text = value.replaceAll("\\s+", " ").trim(); return text.length() <= max ? text : text.substring(0, max) + "…"; }
    private static double elapsedSeconds(long startedNanos) { return Math.round((System.nanoTime() - startedNanos) / 1_000_000.0) / 1000.0; }
}
