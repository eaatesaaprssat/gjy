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
import java.time.Duration;
import java.util.ArrayList;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

/** Invokes C/C++ AST + Joern CPG + CrySL-like semantic protocol analysis. */
@Service
public class CppCryptoAnalysisService {
    private static final Logger log = LoggerFactory.getLogger(CppCryptoAnalysisService.class);
    private static final Properties RUNTIME_SETTINGS = loadRuntimeSettings();
    private final ObjectMapper objectMapper = new ObjectMapper();

    public CppCryptoAnalysisResult analyze(Path codePath, Integer taskId) {
        return analyze(codePath, taskId, null);
    }

    public CppCryptoAnalysisResult analyze(Path codePath, Integer taskId, Path catalog) {
        long serviceStarted = System.nanoTime();
        if (!containsCppSource(codePath)) {
            return CppCryptoAnalysisResult.skipped("未发现 C/C++ 源文件");
        }

        Path script = locateAnalyzerScript();
        if (script == null) {
            return CppCryptoAnalysisResult.failed(
                    "找不到 c-cpp-analyzer/analyzer.py；请设置 crypto.cpp.analyzer.script 或 CRYPTO_CPP_ANALYZER_SCRIPT");
        }

        String python = setting("crypto.cpp.python.executable", "CRYPTO_CPP_PYTHON_EXECUTABLE", "python");
        Path runDir;
        try {
            runDir = Files.createDirectories(Paths.get(System.getProperty("java.io.tmpdir"),
                    "crypto-cpp-analyzer", "task-" + taskId + "-" + System.currentTimeMillis()));
        } catch (IOException e) {
            return CppCryptoAnalysisResult.failed("创建 C/C++ 分析中间结果目录失败：" + e.getMessage());
        }

        Path resultJson = runDir.resolve("cpp-findings.json");
        Path processLog = runDir.resolve("cpp-analyzer.log");
        String cpgMode = setting("crypto.cpp.cpg.mode", "CRYPTO_CPP_CPG_MODE", "required");
        String joernHome = setting("crypto.joern.home", "CRYPTO_JOERN_HOME", "");
        String joernJavaHome = setting("crypto.joern.java.home", "CRYPTO_JOERN_JAVA_HOME", "");
        if (joernHome.isBlank()) {
            Path discoveredJoern = locateJoernHome(script);
            if (discoveredJoern != null) {
                joernHome = discoveredJoern.toString();
                log.info("自动定位到 Joern：{}", joernHome);
            }
        }
        if ("required".equalsIgnoreCase(cpgMode) && joernHome.isBlank()) {
            return CppCryptoAnalysisResult.failed(
                    "Joern CPG 是必需阶段，但未找到 joern-cli。请设置 crypto.joern.home 或 CRYPTO_JOERN_HOME");
        }
        int cpgTimeout = positiveInt(setting("crypto.cpp.cpg.timeout.seconds",
                "CRYPTO_CPP_CPG_TIMEOUT_SECONDS", "600"), 600);
        Duration processTimeout = Duration.ofSeconds(cpgTimeout * 2L + 180L);
        List<String> command = new ArrayList<>();
        command.add(python);
        command.add(script.toString());
        command.add("--project");
        command.add(codePath.toString());
        command.add("--output");
        command.add(resultJson.toString());
        command.add("--cpg-mode");
        command.add(cpgMode);
        command.add("--cpg-work-dir");
        command.add(runDir.resolve("joern-cpp-cpg").toString());
        command.add("--cpg-timeout");
        command.add(String.valueOf(cpgTimeout));
        if (!joernHome.isBlank()) {
            command.add("--joern-home");
            command.add(joernHome);
        }
        log.info("执行 C/C++ 密码 API 分析：{}", command);

        try {
            ProcessBuilder builder = new ProcessBuilder(command)
                    .directory(script.getParent().toFile())
                    .redirectErrorStream(true)
                    .redirectOutput(processLog.toFile());
            if (catalog != null) builder.environment().put("CRYPTO_SENSITIVE_CATALOG", catalog.toString());
            // Do not pass Tomcat/IDEA JMX options to Joern's child JVM.  The
            // Joern Windows launcher treats JAVA_OPTS as its own JVM options;
            // inheriting Tomcat's port 1099 makes joern-parse fail to bind it.
            for (String inheritedJavaOption : List.of(
                    "JAVA_OPTS", "CATALINA_OPTS", "JPDA_OPTS", "JDK_JAVA_OPTIONS",
                    "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JOERN_CLI_OPTS")) {
                builder.environment().remove(inheritedJavaOption);
            }
            if (!joernHome.isBlank()) {
                builder.environment().put("CRYPTO_JOERN_HOME", joernHome);
            }
            if (!joernJavaHome.isBlank()) {
                builder.environment().put("CRYPTO_JOERN_JAVA_HOME", joernJavaHome);
            }
            builder.environment().put("CRYPTO_JOERN_QUERY_XMX",
                    setting("crypto.joern.query.xmx", "CRYPTO_JOERN_QUERY_XMX", "1536m"));
            builder.environment().put("CRYPTO_JOERN_DDG_MAX_METHODS",
                    setting("crypto.joern.ddg.max.methods", "CRYPTO_JOERN_DDG_MAX_METHODS", "2500"));
            Process process = builder.start();
            if (!process.waitFor(processTimeout.toSeconds(), TimeUnit.SECONDS)) {
                process.destroyForcibly();
                CppCryptoAnalysisResult failed = CppCryptoAnalysisResult.failed(
                        "C/C++ AST/CPG 分析超过 " + processTimeout.toMinutes() + " 分钟，已终止");
                failed.setProcessLog(processLog.toString());
                return failed;
            }
            if (process.exitValue() != 0 || !Files.isRegularFile(resultJson)) {
                CppCryptoAnalysisResult failed = CppCryptoAnalysisResult.failed(
                        "C/C++ 分析进程失败，退出码 " + process.exitValue() + "：" + tail(processLog));
                failed.setProcessLog(processLog.toString());
                return failed;
            }
            CppCryptoAnalysisResult result = objectMapper.readValue(
                    Files.readString(resultJson, StandardCharsets.UTF_8), CppCryptoAnalysisResult.class);
            result.getTimings().put("javaServiceWallSeconds", elapsedSeconds(serviceStarted));
            result.setResultFile(resultJson.toString());
            result.setProcessLog(processLog.toString());
            if (result.getMessage() == null || result.getMessage().isBlank()) {
                result.setMessage("C/C++ AST/Joern CPG/协议语义分析完成");
            }
            return result;
        } catch (IOException e) {
            CppCryptoAnalysisResult failed = CppCryptoAnalysisResult.failed(
                    "无法启动 C/C++ 分析器：" + e.getMessage());
            failed.setProcessLog(processLog.toString());
            return failed;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return CppCryptoAnalysisResult.failed("C/C++ 分析被中断");
        }
    }

    public Map<String, Object> buildSummary(CppCryptoAnalysisResult result) {
        Map<String, Object> summary = new LinkedHashMap<>();
        String status = result == null ? "FAILED" : result.getStatus();
        summary.put("cppAnalyzerStatus", status);
        summary.put("cppAnalyzerStatusText", statusText(status));
        summary.put("cppAnalyzerFiles", result == null ? 0 : result.getFilesScanned());
        summary.put("cppFilesDiscovered", result == null ? 0 : result.getFilesDiscovered());
        summary.put("cppFilesSkippedByLibraryFilter", result == null ? 0 : result.getFilesSkippedByLibraryFilter());
        summary.put("cppMatchedLibraries", result == null ? List.of() : result.getMatchedLibraries());
        summary.put("cppAnalyzerFindingCount", result == null ? 0 : result.getFindingCount());
        summary.put("cppAnalyzerParseErrors", result == null ? 0 : result.getParseErrorCount());
        summary.put("cppAnalysisMode", result == null ? "" : result.getAnalysisMode());
        summary.put("cppCpgStatus", result == null ? "SKIPPED" : result.getCpgStatus());
        summary.put("cppCpgMessage", result == null ? "" : result.getCpgMessage());
        summary.put("cppCpgStats", result == null ? Map.of() : result.getCpgStats());
        summary.put("cppCpgArtifacts", result == null ? Map.of() : result.getCpgArtifacts());
        summary.put("cppSemanticRuleCount", result == null ? 0 : result.getSemanticRuleCount());
        summary.put("cppProtocolStats", result == null ? Map.of() : result.getProtocolStats());
        summary.put("cppTimings", result == null ? Map.of() : result.getTimings());
        summary.put("cppAnalyzerAlgorithmStats",
                result == null ? Map.of() : result.getAlgorithmStats());
        summary.put("cppAnalyzerMessage", result == null ? "C/C++ 分析器未返回结果" : result.getMessage());
        summary.put("cppAnalyzerResultFile", result == null ? "" : result.getResultFile());
        return summary;
    }

    public List<RiskAlarm> toRiskAlarms(CppCryptoAnalysisResult result,
                                        Integer systemId, Integer taskId) {
        List<RiskAlarm> risks = new ArrayList<>();
        if (result == null || result.getFindings() == null) {
            return risks;
        }
        for (CppCryptoAnalysisResult.Finding finding : result.getFindings()) {
            RiskAlarm alarm = new RiskAlarm();
            alarm.setSystemId(systemId);
            alarm.setTaskId(taskId);
            alarm.setRiskType(riskType(finding));
            alarm.setRiskLevel(riskLevel(finding.getSeverity()));
            alarm.setRiskDesc(findingDescription(finding));
            alarm.setHandleStatus(0);
            alarm.setCreateTime(new Date());
            risks.add(alarm);
        }
        return risks;
    }

    public String toMarkdown(CppCryptoAnalysisResult result) {
        StringBuilder out = new StringBuilder("\n\n---\n\n# C/C++ 密码 API 误用分析\n\n");
        if (result == null) {
            return out.append("C/C++ 分析器未返回结果。\n").toString();
        }
        out.append("- **状态**：").append(markdown(statusText(result.getStatus()))).append("\n")
                .append("- **分析模式**：").append(markdown(result.getAnalysisMode())).append("\n")
                .append("- **Joern CPG**：").append(markdown(result.getCpgStatus())).append("，")
                .append(markdown(result.getCpgMessage())).append("\n")
                .append("- **CrySL式语义规则**：").append(result.getSemanticRuleCount()).append(" 条\n")
                .append("- **C/C++ 文件过滤**：发现 ").append(result.getFilesDiscovered())
                .append("，命中规则库 ").append(result.getFilesScanned())
                .append("，跳过 ").append(result.getFilesSkippedByLibraryFilter()).append("\n")
                .append("- **命中库**：").append(markdown(String.join(", ", result.getMatchedLibraries()))).append("\n")
                .append("- **发现问题**：").append(result.getFindingCount()).append("\n")
                .append("- **解析失败文件**：").append(result.getParseErrorCount()).append("\n")
                .append("- **中间结果 JSON**：`").append(markdown(result.getResultFile())).append("`\n\n");
        appendTimings(out, result.getTimings());
        if (result.getCpgStats() != null && !result.getCpgStats().isEmpty()) {
            out.append("- **CPG 图统计**：AST边=")
                    .append(result.getCpgStats().getOrDefault("astEdgeCount", 0))
                    .append("，CFG边=").append(result.getCpgStats().getOrDefault("cfgEdgeCount", 0))
                    .append("，调用边=").append(result.getCpgStats().getOrDefault("callEdgeCount", 0))
                    .append("，DDG边=").append(result.getCpgStats().getOrDefault("ddgEdgeCount", 0))
                    .append("\n\n");
        }
        if (result.getProtocolStats() != null && !result.getProtocolStats().isEmpty()) {
            Map<String, Object> stats = result.getProtocolStats();
            out.append("- **协议语义执行**：对象=")
                    .append(stats.getOrDefault("protocolObjectCount", 0))
                    .append("，INTRA问题=").append(stats.getOrDefault("intraFindingCount", 0))
                    .append("，INTER问题=").append(stats.getOrDefault("interFindingCount", 0))
                    .append("，CPG事件=").append(stats.getOrDefault("cpgBackedEventCount", 0))
                    .append("，未匹配调用=").append(stats.getOrDefault("cpgUnmatchedCallCount", 0))
                    .append("\n")
                    .append("- **CPG语义证据**：别名解析=")
                    .append(stats.getOrDefault("aliasResolutionCount", 0))
                    .append("，跨函数分派=").append(stats.getOrDefault("interproceduralDispatchCount", 0))
                    .append("，DDG追踪=").append(stats.getOrDefault("ddgTraceCount", 0))
                    .append("\n\n");
        }
        if (result.getCpgArtifacts() != null && !result.getCpgArtifacts().isEmpty()) {
            out.append("## Joern CPG 中间结果\n\n");
            result.getCpgArtifacts().forEach((name, path) -> out.append("- **")
                    .append(markdown(name)).append("**：`").append(markdown(path)).append("`\n"));
            out.append("\n");
        }

        if ("SKIPPED".equals(result.getStatus())) {
            return out.append("项目中未发现 C/C++ 源文件，本分析阶段跳过。\n").toString();
        }
        if ("FAILED".equals(result.getStatus())) {
            return out.append("**失败原因**：").append(markdown(result.getMessage())).append("\n").toString();
        }
        if (result.getFindings() == null || result.getFindings().isEmpty()) {
            out.append("未发现当前规则覆盖范围内的 C/C++ 密码 API 误用。\n");
        } else {
            int index = 1;
            for (CppCryptoAnalysisResult.Finding finding : result.getFindings()) {
                out.append("## ").append(index++).append(". ")
                        .append(markdown(finding.getTitle())).append("\n\n")
                        .append("- **规则**：`").append(markdown(finding.getRuleId())).append("`\n")
                        .append("- **等级**：").append(markdown(finding.getSeverity())).append("\n")
                        .append("- **算法/API**：").append(markdown(finding.getAlgorithm())).append(" / `")
                        .append(markdown(finding.getApi())).append("`\n")
                        .append("- **位置**：`").append(markdown(finding.getFile())).append(":")
                        .append(finding.getLine()).append("`\n")
                        .append("- **问题**：").append(markdown(finding.getMessage())).append("\n")
                        .append("- **实际值/行为**：").append(markdown(finding.getActual())).append("\n")
                        .append("- **安全要求**：").append(markdown(finding.getExpected())).append("\n")
                        .append("- **证据代码**：`").append(markdown(finding.getEvidence())).append("`\n");
                out.append("- **修复建议**：").append(markdown(finding.getRecommendation())).append("\n\n");
            }
        }
        if (result.getParseErrors() != null && !result.getParseErrors().isEmpty()) {
            out.append("## 未完成解析的文件\n\n");
            for (CppCryptoAnalysisResult.ParseError error : result.getParseErrors()) {
                out.append("- `").append(markdown(error.getFile())).append(":")
                        .append(error.getLine()).append("`：")
                        .append(markdown(error.getMessage())).append("\n");
            }
        }
        return out.toString();
    }

    private Path locateAnalyzerScript() {
        String configured = setting("crypto.cpp.analyzer.script",
                "CRYPTO_CPP_ANALYZER_SCRIPT", "");
        if (!configured.isBlank()) {
            Path path = Paths.get(configured).toAbsolutePath().normalize();
            if (Files.isRegularFile(path)) {
                return path;
            }
            log.warn("配置的 C/C++ 分析器不存在，将继续自动查找：{}", path);
        }
        LinkedHashSet<Path> roots = new LinkedHashSet<>();
        roots.add(Paths.get(System.getProperty("user.dir")).toAbsolutePath().normalize());
        try {
            Path codeSource = Paths.get(CppCryptoAnalysisService.class.getProtectionDomain()
                    .getCodeSource().getLocation().toURI()).toAbsolutePath().normalize();
            roots.add(Files.isDirectory(codeSource) ? codeSource : codeSource.getParent());
        } catch (URISyntaxException | RuntimeException e) {
            log.debug("无法从类加载位置定位 C/C++ 分析器：{}", e.getMessage());
        }
        List<Path> candidates = new ArrayList<>();
        for (Path root : roots) {
            addAnalyzerCandidates(root, candidates);
        }
        for (Path candidate : candidates) {
            if (Files.isRegularFile(candidate)) {
                log.info("定位到 C/C++ 分析器：{}", candidate);
                return candidate;
            }
        }
        log.warn("未定位到 C/C++ 分析器，已检查：{}", candidates);
        return null;
    }

    private Path locateJoernHome(Path analyzerScript) {
        LinkedHashSet<Path> candidates = new LinkedHashSet<>();
        Path scriptDir = analyzerScript == null ? null : analyzerScript.getParent();
        if (scriptDir != null) {
            candidates.add(scriptDir.resolve("joern").resolve("joern-cli"));
            for (Path base = scriptDir; base != null; base = base.getParent()) {
                candidates.add(base.resolve("joern").resolve("joern-cli"));
                candidates.add(base.resolve("python-analyzer").resolve("joern").resolve("joern-cli"));
                candidates.add(base.resolve("crypto").resolve("python-analyzer")
                        .resolve("joern").resolve("joern-cli"));
            }
        }
        for (Path candidate : candidates) {
            Path normalized = candidate.toAbsolutePath().normalize();
            if (isJoernHome(normalized)) {
                return normalized;
            }
        }
        log.warn("未自动定位到 Joern，已检查：{}", candidates);
        return null;
    }

    private static boolean isJoernHome(Path path) {
        return Files.isRegularFile(path.resolve("joern.bat"))
                && Files.isRegularFile(path.resolve("joern-parse.bat"));
    }

    private static void addAnalyzerCandidates(Path start, List<Path> candidates) {
        for (Path base = start; base != null; base = base.getParent()) {
            candidates.add(base.resolve("c-cpp-analyzer").resolve("analyzer.py"));
            candidates.add(base.resolve("WEB-INF").resolve("c-cpp-analyzer").resolve("analyzer.py"));
            candidates.add(base.resolve("crypto").resolve("c-cpp-analyzer").resolve("analyzer.py"));
        }
    }

    private boolean containsCppSource(Path codePath) {
        try (Stream<Path> paths = Files.walk(codePath)) {
            return paths.anyMatch(path -> {
                if (!Files.isRegularFile(path)) return false;
                String name = path.getFileName().toString().toLowerCase();
                return name.endsWith(".c") || name.endsWith(".cc") || name.endsWith(".cpp")
                        || name.endsWith(".cxx") || name.endsWith(".h") || name.endsWith(".hh")
                        || name.endsWith(".hpp") || name.endsWith(".hxx");
            });
        } catch (IOException e) {
            log.warn("检查 C/C++ 源文件失败：{}", e.getMessage());
            return false;
        }
    }

    private static String setting(String property, String environment, String fallback) {
        String value = System.getProperty(property);
        if (value == null || value.isBlank()) {
            value = System.getenv(environment);
        }
        if (value == null || value.isBlank()) {
            value = RUNTIME_SETTINGS.getProperty(property);
        }
        return value == null || value.isBlank() ? fallback : value.trim();
    }

    private static Properties loadRuntimeSettings() {
        Properties properties = new Properties();
        try (InputStream stream = CppCryptoAnalysisService.class.getClassLoader()
                .getResourceAsStream("crypto-runtime.properties")) {
            if (stream != null) {
                properties.load(stream);
            }
        } catch (IOException e) {
            log.warn("读取 crypto-runtime.properties 失败：{}", e.getMessage());
        }
        return properties;
    }

    private static int positiveInt(String value, int fallback) {
        try {
            int parsed = Integer.parseInt(value);
            return parsed > 0 ? parsed : fallback;
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    private static String tail(Path logFile) {
        try {
            String content = Files.readString(logFile, StandardCharsets.UTF_8).trim();
            return content.length() <= 800 ? content : content.substring(content.length() - 800);
        } catch (IOException e) {
            return "无法读取进程日志";
        }
    }

    private static int riskLevel(String severity) {
        if (severity == null) return 2;
        return switch (severity.toUpperCase()) {
            case "CRITICAL", "HIGH" -> 1;
            case "MEDIUM" -> 2;
            default -> 3;
        };
    }

    private static int riskType(CppCryptoAnalysisResult.Finding finding) {
        String text = (finding.getRuleId() + " " + finding.getAlgorithm() + " " + finding.getCategory()).toLowerCase();
        if (text.contains("authentication") || text.contains("-auth") || text.contains("gov-ac-")) return 5;
        if (text.contains("transport")) return 3;
        if (text.contains("sm2") || text.contains("sm3") || text.contains("sm4") || text.contains("zuc")) return 1;
        if (text.contains("tls") || text.contains("ssl")) return 3;
        if (text.contains("random") || text.contains("nonce") || text.contains("iv")) return 6;
        return 2;
    }

    private static String findingDescription(CppCryptoAnalysisResult.Finding finding) {
        StringBuilder out = new StringBuilder();
        out.append("[C/C++][").append(finding.getRuleId()).append("] ")
                .append(finding.getTitle()).append("：").append(finding.getMessage())
                .append(" [").append(finding.getFile()).append(":").append(finding.getLine()).append("]")
                .append("；算法：").append(finding.getAlgorithm())
                .append("；API：").append(finding.getApi())
                .append("；实际：").append(finding.getActual())
                .append("；要求：").append(finding.getExpected());
        out.append("；建议：").append(finding.getRecommendation());
        return brief(out.toString(), 1200);
    }

    private static String statusText(String status) {
        if (status == null) return "失败";
        return switch (status) {
            case "SUCCESS" -> "完成";
            case "PARTIAL" -> "部分完成";
            case "SKIPPED" -> "跳过（无源码或未命中规则库）";
            default -> "失败";
        };
    }

    private static String markdown(String value) {
        if (value == null) return "";
        return value.replace("\\", "\\\\").replace("`", "\\`")
                .replace("\r", " ").replace("\n", " ");
    }

    private static String brief(String value, int maximum) {
        if (value == null) return "";
        String compact = value.replace('\r', ' ').replace('\n', ' ').replaceAll("\\s+", " ").trim();
        return compact.length() <= maximum ? compact : compact.substring(0, maximum) + "…";
    }

    private static double elapsedSeconds(long startedNanos) {
        return Math.round((System.nanoTime() - startedNanos) / 1_000_000.0) / 1000.0;
    }

    private static void appendTimings(StringBuilder out, Map<String, Double> timings) {
        if (timings == null || timings.isEmpty()) return;
        out.append("- **阶段耗时（秒）**：总计=").append(timings.getOrDefault("javaServiceWallSeconds",
                        timings.getOrDefault("totalSeconds", 0.0)))
                .append("，Joern构图=").append(timings.getOrDefault("joernParseSeconds", 0.0))
                .append("，CPG查询=").append(timings.getOrDefault("joernQuerySeconds", 0.0))
                .append("，协议语义=").append(timings.getOrDefault("protocolAnalysisSeconds", 0.0))
                .append("，安全流=").append(timings.getOrDefault("securityFlowAnalysisSeconds", 0.0))
                .append("\n\n");
    }
}


