package com.service;

import com.entity.RiskAlarm;
import org.apache.commons.csv.CSVFormat;
import org.apache.commons.csv.CSVParser;
import org.apache.commons.csv.CSVRecord;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileVisitOption;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Date;
import java.util.LinkedHashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;

/**
 * HeadlessJavaScanner 适配层。扫描器作为独立进程运行，避免 Soot/CrySL
 * 与 Web 应用的 Spring、日志框架等依赖发生冲突。
 */
@Service
public class CommercialCryptoSastService {
    private static final Logger log = LoggerFactory.getLogger(CommercialCryptoSastService.class);
    private static final DateTimeFormatter RUN_ID = DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss-SSS");
    private static final int DEFAULT_PROCESS_TIMEOUT_SECONDS = 300;
    private static final int DEFAULT_ANALYSIS_TIMEOUT_MILLIS = 30_000;
    private static final int MAX_ARTIFACTS = 5;
    private static final String COMMERCIAL_RULE_SET_NAME = "国密规则";
    private static final String SECURITY_RULE_SET_NAME = "SAST-Security-CrySL";
    private static final Pattern CRYSL_SPEC = Pattern.compile("(?m)^\\s*SPEC\\s+([A-Za-z_$][A-Za-z0-9_.$]*)");
    private static final Pattern JAVA_IMPORT = Pattern.compile(
            "(?m)^\\s*import\\s+(?:static\\s+)?([A-Za-z_$][A-Za-z0-9_.$]*(?:\\.\\*)?)\\s*;");
    private static final Pattern JAVA_PACKAGE = Pattern.compile(
            "(?m)^\\s*package\\s+([A-Za-z_$][A-Za-z0-9_.$]*)\\s*;");
    private static final Pattern JAVA_PUBLIC_TYPE = Pattern.compile(
            "(?m)^\\s*public\\s+(?:(?:abstract|final|sealed|non-sealed|static)\\s+)*"
                    + "(?:class|interface|enum|record)\\s+([A-Za-z_$][A-Za-z0-9_$]*)\\b");

    private static final String DEFAULT_SAST_ROOT =
            "D:\\Data security & crypto appliance security analysis system\\graduation project\\api misuse\\crysl\\cognicrypt_sast";

    public CommercialCryptoSastResult analyze(Path projectDir, Integer taskId) {
        long totalStarted = System.nanoTime();
        Map<String, Double> timings = new LinkedHashMap<>();
        if (!booleanSetting("crypto.sast.enabled", "CRYPTO_SAST_ENABLED", true)) {
            return CommercialCryptoSastResult.skipped("SAST 已通过配置禁用");
        }

        Path runtimeRoot = resolveRuntimeRoot();
        String defaultScanner = runtimeRoot == null
                ? Paths.get(DEFAULT_SAST_ROOT, "CryptoAnalysis", "apps",
                        "HeadlessJavaScanner-5.0.2-SNAPSHOT-jar-with-dependencies.jar").toString()
                : runtimeRoot.resolve(Paths.get("bin",
                        "HeadlessJavaScanner-5.0.2-SNAPSHOT-jar-with-dependencies.jar")).toString();
        Path scannerJar = settingPath("crypto.sast.scanner.jar", "CRYPTO_SAST_SCANNER_JAR", defaultScanner);
        String javaExecutable = setting("crypto.sast.java", "CRYPTO_SAST_JAVA", defaultJavaExecutable());
        String dependencyClasspath = setting("crypto.sast.classpath", "CRYPTO_SAST_CLASSPATH",
                defaultDependencyClasspath(runtimeRoot));
        List<RuleSetConfig> ruleSets = resolveRuleSets(runtimeRoot);

        if (!Files.isRegularFile(scannerJar)) {
            return CommercialCryptoSastResult.failed("找不到 HeadlessJavaScanner JAR：" + scannerJar, List.of());
        }
        if (ruleSets.isEmpty()) {
            return CommercialCryptoSastResult.failed("没有找到可执行的 CrySL 规则集", List.of());
        }

        long phaseStarted = System.nanoTime();
        JavaImportFilter importFilter = inspectJavaImports(projectDir, ruleSets);
        timings.put("importFilteringSeconds", elapsedSeconds(phaseStarted));
        if (importFilter.eligibleClasses().isEmpty()) {
            CommercialCryptoSastResult notApplicable = CommercialCryptoSastResult.notApplicable(
                    "发现 " + importFilter.discoveredFiles()
                            + " 个Java文件，但没有文件import当前CrySL/SPEC规则覆盖的安全库；按导入白名单策略无需启动SAST");
            setSourceStats(notApplicable, importFilter);
            finishTimings(notApplicable, timings, totalStarted);
            return notApplicable;
        }

        Path reportRoot = resolveReportRoot(projectDir).resolve("task-" + taskId + "-" + RUN_ID.format(LocalDateTime.now()));
        try {
            Files.createDirectories(reportRoot);
        } catch (IOException e) {
            return CommercialCryptoSastResult.failed("无法创建 SAST 报告目录：" + e.getMessage(), List.of());
        }

        phaseStarted = System.nanoTime();
        List<Path> artifacts = findArtifacts(projectDir);
        String buildLog = "";
        if (artifacts.isEmpty() && booleanSetting("crypto.sast.autoBuild", "CRYPTO_SAST_AUTO_BUILD", true)) {
            BuildResult buildResult = buildMavenProject(projectDir);
            buildLog = buildResult.message;
            artifacts = findArtifacts(projectDir);
        }
        if (artifacts.isEmpty() && booleanSetting("crypto.sast.sourceFallback.enabled",
                "CRYPTO_SAST_SOURCE_FALLBACK_ENABLED", true)) {
            Path fallbackDir = reportRoot.resolve("_source-fallback");
            Path fallbackJar = fallbackDir.resolve("source-fallback.jar");
            BuildResult sourceBuild = compileSourceArtifact(projectDir, importFilter.eligibleSourceFiles(),
                    dependencyClasspath, fallbackDir, fallbackJar);
            buildLog = buildLog.isBlank() ? sourceBuild.message : buildLog + "；" + sourceBuild.message;
            if (sourceBuild.success && Files.isRegularFile(fallbackJar)) {
                artifacts = List.of(fallbackJar);
            }
        }
        timings.put("artifactDiscoveryAndBuildSeconds", elapsedSeconds(phaseStarted));
        if (artifacts.isEmpty()) {
            String detail = buildLog.isBlank() ? "" : "；自动构建结果：" + buildLog;
            CommercialCryptoSastResult skipped = CommercialCryptoSastResult.skipped(
                    "未找到可供 SAST 分析的 JAR，Maven构建和Java源码兜底编译均未生成可分析制品" + detail);
            setSourceStats(skipped, importFilter);
            finishTimings(skipped, timings, totalStarted);
            return skipped;
        }

        List<CommercialCryptoSastResult.Finding> findings = new ArrayList<>();
        Set<Path> analyzedArtifacts = new LinkedHashSet<>();
        List<Path> reportDirectories = new ArrayList<>();
        List<String> failures = new ArrayList<>();

        phaseStarted = System.nanoTime();
        int artifactIndex = 0;
        int successfulScans = 0;
        int selectedRuleCount = importFilter.selectedRuleCount();
        for (Path artifact : artifacts.stream().limit(MAX_ARTIFACTS).toList()) {
            Set<List<String>> recordedEvidence = new LinkedHashSet<>();
            Path artifactReportDir = reportRoot.resolve(String.format(Locale.ROOT, "%02d-%s",
                    ++artifactIndex, safeFileName(artifact.getFileName().toString())));
            for (RuleSetConfig ruleSet : ruleSets) {
                List<Path> selectedRules = importFilter.selectedRules(ruleSet.name());
                if (selectedRules.isEmpty()) {
                    continue;
                }
                Path reportDir = artifactReportDir.resolve(safeFileName(ruleSet.name()));
                reportDirectories.add(reportDir);
                try {
                    Files.createDirectories(reportDir);
                    Path filteredRulesDir = stageSelectedRules(
                            artifactReportDir.resolve("_selected-rules").resolve(safeFileName(ruleSet.name())),
                            ruleSet.path(), selectedRules);
                    ScanExecution execution = runScanner(javaExecutable, scannerJar, filteredRulesDir,
                            dependencyClasspath, artifact, reportDir);
                    if (!execution.success) {
                        failures.add(artifact.getFileName() + "/" + ruleSet.name() + "：" + execution.message);
                        continue;
                    }
                    Path csv = reportDir.resolve("CryptoAnalysis-Report.csv");
                    if (Files.isRegularFile(csv)) {
                        for (var finding : readCsv(csv, ruleSet.name(), ruleSet.commercial())) {
                            var evidence = List.of(finding.getClassName(), finding.getMethod(),
                                    finding.getStatement(), Integer.toString(finding.getLineNumber()),
                                    finding.getErrorType(), finding.getViolatedRule(), finding.getMessage());
                            if (recordedEvidence.add(evidence)) findings.add(finding);
                        }
                    }
                    analyzedArtifacts.add(artifact);
                    successfulScans++;
                } catch (Exception e) {
                    log.error("SAST 扫描失败：{} / {}", artifact, ruleSet.name(), e);
                    failures.add(artifact.getFileName() + "/" + ruleSet.name() + "：" + e.getMessage());
                }
            }
        }
        timings.put("scannerExecutionSeconds", elapsedSeconds(phaseStarted));

        if (analyzedArtifacts.isEmpty()) {
            CommercialCryptoSastResult failed = CommercialCryptoSastResult.failed(
                    failures.isEmpty() ? "SAST 未能完成任何制品分析" : String.join("；", failures), reportDirectories);
            setSourceStats(failed, importFilter);
            finishTimings(failed, timings, totalStarted);
            return failed;
        }

        phaseStarted = System.nanoTime();
        findings = new ArrayList<>(findings.stream().filter(importFilter::matchesFinding).toList());
        for (var finding : findings) {
            importFilter.sourceFilesByClass().entrySet().stream()
                    .filter(entry -> finding.getClassName().equals(entry.getKey())
                            || finding.getClassName().startsWith(entry.getKey() + "$"))
                    .max(Comparator.comparingInt(entry -> entry.getKey().length()))
                    .ifPresent(entry -> finding.setSourceFile(entry.getValue().getFileName().toString()));
        }
        timings.put("reportFilteringSeconds", elapsedSeconds(phaseStarted));

        String message = "按Java导入段及CrySL谓词依赖筛选 " + selectedRuleCount + " 条原生CrySL规则，完成 "
                + successfulScans + " 次扫描，分析 "
                + analyzedArtifacts.size() + " 个 Java 制品；源码过滤：发现 "
                + importFilter.discoveredFiles() + " 个Java文件，命中规则库 "
                + importFilter.eligibleClasses().size() + " 个，发现 " + findings.size() + " 项 CrySL 违规";
        if (!buildLog.isBlank()) {
            message += "；制品准备：" + buildLog;
        }
        if (!failures.isEmpty()) {
            message += "；另有 " + failures.size() + " 个制品失败：" + String.join("；", failures);
        }
        if (artifacts.size() > MAX_ARTIFACTS) {
            message += "；已达到制品分析上限，尚有 " + (artifacts.size() - MAX_ARTIFACTS) + " 个制品未分析";
        }
        CommercialCryptoSastResult result = new CommercialCryptoSastResult(CommercialCryptoSastResult.Status.SUCCESS,
                message, findings, new ArrayList<>(analyzedArtifacts), reportDirectories);
        result.setAnalysisCopyAdapted(buildLog.contains("ANALYSIS_COPY_ADAPTED"));
        result.setExecutionComplete(failures.isEmpty() && artifacts.size() <= MAX_ARTIFACTS
                && !buildLog.contains("未编译文件："));
        setSourceStats(result, importFilter);
        finishTimings(result, timings, totalStarted);
        return result;
    }

    public List<RiskAlarm> toRiskAlarms(CommercialCryptoSastResult result, Integer systemId, Integer taskId) {
        if (result == null || result.getStatus() != CommercialCryptoSastResult.Status.SUCCESS) {
            return List.of();
        }
        List<RiskAlarm> alarms = new ArrayList<>();
        for (CommercialCryptoSastResult.Finding finding : result.getFindings()) {
            RiskAlarm alarm = new RiskAlarm();
            alarm.setSystemId(systemId);
            alarm.setTaskId(taskId);
            alarm.setRiskType(riskType(finding));
            alarm.setRiskLevel(riskLevel(finding.getErrorType()));
            alarm.setRiskDesc(limit(buildDescription(finding), 950));
            alarm.setHandleStatus(0);
            alarm.setCreateTime(new Date());
            alarms.add(alarm);
        }
        return alarms;
    }

    static void restoreSourceLocations(Path project, List<RiskAlarm> alarms) throws IOException {
        Map<String, String> files = new LinkedHashMap<>();
        try (Stream<Path> sources = Files.walk(project)) {
            for (Path source : sources.filter(Files::isRegularFile)
                    .filter(path -> !isGeneratedAnalysisPath(path))
                    .filter(path -> path.toString().endsWith(".java")).toList()) {
                String content = Files.readString(source, StandardCharsets.UTF_8);
                Matcher type = JAVA_PUBLIC_TYPE.matcher(content);
                String name = type.find() ? type.group(1) : source.getFileName().toString().replaceFirst("\\.java$", "");
                Matcher pkg = JAVA_PACKAGE.matcher(content);
                String qualified = pkg.find() ? pkg.group(1) + "." + name : name;
                String file = source.getFileName().toString();
                files.merge(qualified, file, (first, second) -> first.equals(second) ? first : "");
            }
        }
        for (RiskAlarm alarm : alarms) {
            String location = alarm.getRiskLocation();
            int separator = location.lastIndexOf(':');
            if (!alarm.getRiskDesc().contains("[CrySL/") || separator < 0) continue;
            String owner = location.substring(0, separator).split("\\$", 2)[0];
            String file = files.get(owner);
            if (file != null && !file.isBlank()) {
                alarm.setRiskDesc(alarm.getRiskDesc().replace("[" + location + "]",
                        "[" + file + location.substring(separator) + "]"));
            }
        }
    }

    public Map<String, Object> buildSummary(CommercialCryptoSastResult result) {
        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("sastStatus", result.getStatus().name());
        summary.put("sastAnalysisCopyAdapted", result.isAnalysisCopyAdapted());
        summary.put("sastStatusText", statusText(result.getStatus()));
        summary.put("sastMessage", result.getMessage());
        summary.put("sastArtifactCount", result.getAnalyzedArtifacts().size());
        summary.put("sastSourceFilesDiscovered", result.getSourceFilesDiscovered());
        summary.put("sastSourceFilesMatched", result.getSourceFilesMatched());
        summary.put("sastFindingCount", result.getFindings().size());
        List<CommercialCryptoSastResult.Finding> commercial = filterFindings(result.getFindings(), true);
        List<CommercialCryptoSastResult.Finding> nativeRules = filterFindings(result.getFindings(), false);
        summary.put("sastCommercialFindingCount", commercial.size());
        summary.put("sastNativeFindingCount", nativeRules.size());
        Map<String, Integer> ruleSetStats = ruleSetCounts(result.getFindings());
        summary.put("sastRuleSetCount", ruleSetStats.size());
        summary.put("sastRuleSetStats", ruleSetStats);
        summary.put("sastAlgorithmStats", algorithmCounts(commercial));
        summary.put("sastReportPath", result.getReportDirectories().isEmpty()
                ? "" : result.getReportDirectories().get(0).getParent().toString());
        summary.put("sastTimings", result.getTimings());
        return summary;
    }

    public String toMarkdown(CommercialCryptoSastResult result) {
        StringBuilder out = new StringBuilder();
        out.append("\n\n---\n\n# CrySL/SAST 密码 API 检测\n\n")
                .append("- 执行状态：**").append(statusText(result.getStatus())).append("**\n")
                .append("- 说明：").append(markdown(result.getMessage())).append("\n")
                .append("- 已分析制品：").append(result.getAnalyzedArtifacts().size()).append("\n")
                .append("- CrySL 违规：").append(result.getFindings().size()).append("\n");
        if (!result.getTimings().isEmpty()) {
            out.append("- 阶段耗时（秒）：总计=").append(result.getTimings().getOrDefault("totalSeconds", 0.0))
                    .append("，导入过滤=").append(result.getTimings().getOrDefault("importFilteringSeconds", 0.0))
                    .append("，制品发现/构建=").append(result.getTimings().getOrDefault("artifactDiscoveryAndBuildSeconds", 0.0))
                    .append("，CrySL扫描=").append(result.getTimings().getOrDefault("scannerExecutionSeconds", 0.0))
                    .append("\n");
        }
        if (!result.getReportDirectories().isEmpty()) {
            out.append("- 中间报告目录：`").append(result.getReportDirectories().get(0).getParent()).append("`\n");
        }
        if (result.getFindings().isEmpty()) {
            out.append("\n暂无可展示的 CrySL 违规。若状态为“跳过”或“失败”，本次结果不能作为 SAST 合规证明。\n");
            return out.toString();
        }
        List<CommercialCryptoSastResult.Finding> nativeFindings = filterFindings(result.getFindings(), false);
        List<CommercialCryptoSastResult.Finding> commercialFindings = filterFindings(result.getFindings(), true);

        if (nativeRulesEnabled()) {
            out.append("\n## 一、原生 SAST 规则检测\n\n")
                    .append("覆盖 JCA、Bouncy Castle、Bouncy Castle-JCA 和 Tink 原始 CrySL 规则。\n\n");
            if (nativeFindings.isEmpty()) {
                out.append("本次未发现原生 SAST 规则违规。\n");
            } else {
                Map<String, List<CommercialCryptoSastResult.Finding>> byRuleSet = groupByRuleSet(nativeFindings);
                out.append("| 原生规则集 | 问题数 | 发现的问题类型 |\n|---|---:|---|\n");
                for (Map.Entry<String, List<CommercialCryptoSastResult.Finding>> entry : byRuleSet.entrySet()) {
                    out.append('|').append(entry.getKey()).append('|').append(entry.getValue().size())
                            .append('|').append(markdown(issueTypeSummary(entry.getValue()))).append("|\n");
                }
                for (Map.Entry<String, List<CommercialCryptoSastResult.Finding>> entry : byRuleSet.entrySet()) {
                    out.append("\n### ").append(entry.getKey()).append("：发现 ")
                            .append(entry.getValue().size()).append(" 个问题\n");
                    appendFindingDetails(out, entry.getValue(), false);
                }
            }
        }

        out.append(nativeRulesEnabled() ? "\n## 二、国密规则检测\n\n" : "\n## 国密规则检测\n\n");
        if (commercialFindings.isEmpty()) {
            out.append("本次未发现 SM2、SM3、SM4、ZUC 国密规则违规。\n");
            return out.toString();
        }
        Map<String, List<CommercialCryptoSastResult.Finding>> grouped = groupByAlgorithm(commercialFindings);
        out.append("\n### 国密算法问题概览\n\n")
                .append("| 国密算法 | 问题数 | 发现的问题类型 | 结论 |\n")
                .append("|---|---:|---|---|\n");
        for (Map.Entry<String, List<CommercialCryptoSastResult.Finding>> entry : grouped.entrySet()) {
            out.append('|').append(entry.getKey())
                    .append('|').append(entry.getValue().size())
                    .append('|').append(markdown(issueTypeSummary(entry.getValue())))
                    .append("|存在不合规使用|\n");
        }

        for (Map.Entry<String, List<CommercialCryptoSastResult.Finding>> entry : grouped.entrySet()) {
            String algorithm = entry.getKey();
            out.append("\n### ").append(algorithm).append("：发现 ")
                    .append(entry.getValue().size()).append(" 个问题\n\n")
                    .append(algorithmDescription(algorithm)).append("\n");
            appendFindingDetails(out, entry.getValue(), true);
        }
        return out.toString();
    }

    private static void appendFindingDetails(StringBuilder out,
                                             List<CommercialCryptoSastResult.Finding> findings,
                                             boolean commercial) {
        int index = 0;
        for (CommercialCryptoSastResult.Finding finding : findings) {
            ProblemDetail detail = diagnose(finding);
            String location = finding.getSourceLocation();
            String label = commercial ? finding.getAlgorithm() : finding.getStandardCategory();
            out.append("\n#### ").append(label).append('-').append(++index).append(' ')
                    .append(errorTypeText(finding.getErrorType())).append("\n\n")
                    .append("- **规则来源**：").append(markdown(finding.getRuleSet())).append("\n")
                    .append("- **问题分类**：").append(markdown(label)).append("\n")
                    .append("- **代码位置**：`").append(markdown(location)).append("`\n")
                    .append("- **所在方法**：`").append(markdown(finding.getMethod())).append("`\n")
                    .append("- **违规对象/规则**：`").append(markdown(finding.getViolatedRule())).append("`\n")
                    .append("- **涉及参数或操作**：").append(markdown(detail.subject())).append("\n")
                    .append("- **检测到的实际值/行为**：").append(markdown(detail.actual())).append("\n")
                    .append("- **CrySL 规则要求**：").append(markdown(detail.expected())).append("\n")
                    .append("- **报错原因**：").append(markdown(detail.reason())).append("\n")
                    .append("- **安全影响**：").append(markdown(detail.impact())).append("\n")
                    .append("- **整改建议**：").append(markdown(detail.remediation())).append("\n")
                    .append("- **对应中间语句**：`").append(markdown(finding.getStatement())).append("`\n")
                    .append("- **扫描器原始证据**：").append(markdown(limit(flatten(finding.getMessage()), 600))).append("\n");
        }
    }

    private ScanExecution runScanner(String javaExecutable, Path scannerJar, Path rulesDir,
                                     String dependencyClasspath, Path artifact, Path reportDir)
            throws IOException, InterruptedException {
        List<String> command = new ArrayList<>(List.of(
                javaExecutable, "-Xmx4g", "-Xss20m", "-jar", scannerJar.toString(),
                "--appPath", artifact.toString(),
                "--rulesDir", rulesDir.toString()
        ));
        if (dependencyClasspath != null && !dependencyClasspath.isBlank()) {
            command.add("--addClassPath");
            command.add(dependencyClasspath);
        }
        command.addAll(List.of(
                "--framework", "Soot",
                "--cg", "CHA",
                "--timeout", integerSetting("crypto.sast.analysis.timeoutMillis",
                        "CRYPTO_SAST_ANALYSIS_TIMEOUT_MILLIS", DEFAULT_ANALYSIS_TIMEOUT_MILLIS).toString(),
                "--reportPath", reportDir.toString(),
                "--reportFormat", "TXT,SARIF,CSV"
        ));

        Path processLog = reportDir.resolve("scanner-process.log");
        log.info("执行商密 SAST：{}", artifact);
        Process process = new ProcessBuilder(command)
                .redirectErrorStream(true)
                .redirectOutput(processLog.toFile())
                .start();
        int timeout = integerSetting("crypto.sast.process.timeoutSeconds",
                "CRYPTO_SAST_PROCESS_TIMEOUT_SECONDS", DEFAULT_PROCESS_TIMEOUT_SECONDS);
        boolean completed = process.waitFor(timeout, TimeUnit.SECONDS);
        if (!completed) {
            process.destroyForcibly();
            process.waitFor(10, TimeUnit.SECONDS);
            return new ScanExecution(false, "扫描超时（" + timeout + " 秒），日志：" + processLog);
        }
        if (process.exitValue() != 0) {
            return new ScanExecution(false, "扫描器退出码 " + process.exitValue() + "，日志：" + processLog);
        }
        return new ScanExecution(true, "完成");
    }

    private static Path stageSelectedRules(Path targetRoot, Path sourceRoot, List<Path> selectedRules)
            throws IOException {
        Files.createDirectories(targetRoot);
        for (Path source : selectedRules) {
            Path relative;
            try {
                relative = source.toAbsolutePath().normalize().startsWith(sourceRoot.toAbsolutePath().normalize())
                        ? sourceRoot.toAbsolutePath().normalize().relativize(source.toAbsolutePath().normalize())
                        : source.getFileName();
            } catch (IllegalArgumentException e) {
                relative = source.getFileName();
            }
            Path target = targetRoot.resolve(relative);
            Files.createDirectories(target.getParent());
            Files.copy(source, target, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        }
        return targetRoot;
    }

    private BuildResult buildMavenProject(Path projectDir) {
        Path pom = projectDir.resolve("pom.xml");
        if (!Files.isRegularFile(pom)) {
            return new BuildResult(false, "未发现 pom.xml");
        }
        String mavenExecutable = setting("crypto.sast.maven", "CRYPTO_SAST_MAVEN", "mvn.cmd");
        Path logFile = projectDir.resolve(".crypto-sast-maven-build.log");
        try {
            Process process = new ProcessBuilder(mavenExecutable, "-DskipTests", "package")
                    .directory(projectDir.toFile())
                    .redirectErrorStream(true)
                    .redirectOutput(logFile.toFile())
                    .start();
            int timeout = integerSetting("crypto.sast.build.timeoutSeconds",
                    "CRYPTO_SAST_BUILD_TIMEOUT_SECONDS", 300);
            boolean completed = process.waitFor(timeout, TimeUnit.SECONDS);
            if (!completed) {
                process.destroyForcibly();
                return new BuildResult(false, "Maven 构建超时，日志：" + logFile);
            }
            return process.exitValue() == 0
                    ? new BuildResult(true, "Maven 构建成功")
                    : new BuildResult(false, "Maven 构建失败（退出码 " + process.exitValue() + "），日志：" + logFile);
        } catch (Exception e) {
            return new BuildResult(false, "无法执行 Maven：" + e.getMessage());
        }
    }

    private BuildResult compileSourceArtifact(Path projectDir, List<Path> sourceFiles,
                                              String dependencyClasspath, Path workDir,
                                              Path artifact) {
        if (sourceFiles == null || sourceFiles.isEmpty()) {
            return new BuildResult(false, "源码兜底编译未找到命中CrySL规则的Java文件");
        }
        Path classesDir = workDir.resolve("classes");
        Path argsFile = workDir.resolve("javac.args");
        Path logFile = workDir.resolve("javac.log");
        try {
            Files.createDirectories(classesDir);
            List<PreparedSource> preparedSources = prepareCompilationSources(
                    sourceFiles, workDir.resolve("normalized-sources"));
            LinkedHashSet<Path> sourceRoots = new LinkedHashSet<>();
            sourceRoots.add(projectDir.toAbsolutePath().normalize());
            for (Path conventional : List.of(projectDir.resolve("src/main/java"),
                    projectDir.resolve("src/test/java"))) {
                if (Files.isDirectory(conventional)) sourceRoots.add(conventional.toAbsolutePath().normalize());
            }
            for (Path source : sourceFiles) {
                sourceRoots.add(inferSourceRoot(source));
            }
            preparedSources.stream().map(PreparedSource::sourceRoot).forEach(sourceRoots::add);

            String externalClasspath = sourceCompilationClasspath(projectDir, dependencyClasspath);
            String compileClasspath = classesDir.toAbsolutePath() + (externalClasspath.isBlank() ? ""
                    : java.io.File.pathSeparator + externalClasspath);
            List<String> baseArguments = new ArrayList<>(List.of(
                    "-encoding", "UTF-8", "-proc:none", "-g",
                    "-d", argFileValue(classesDir),
                    "-sourcepath", argFileValue(sourceRoots.stream().map(Path::toString)
                            .reduce((left, right) -> left + java.io.File.pathSeparator + right).orElse(""))
            ));
            if (!compileClasspath.isBlank()) {
                baseArguments.add("-classpath");
                baseArguments.add(argFileValue(compileClasspath));
            }
            List<String> arguments = new ArrayList<>(baseArguments);
            preparedSources.stream().map(PreparedSource::compiled).map(Path::toAbsolutePath).map(Path::normalize)
                    .map(Path::toString).map(CommercialCryptoSastService::argFileValue)
                    .forEach(arguments::add);
            Files.write(argsFile, arguments, StandardCharsets.UTF_8);

            String javac = setting("crypto.sast.javac", "CRYPTO_SAST_JAVAC", defaultJavacExecutable());
            Process process = new ProcessBuilder(javac, "@" + argsFile.toAbsolutePath())
                    .directory(projectDir.toFile())
                    .redirectErrorStream(true)
                    .redirectOutput(logFile.toFile())
                    .start();
            int timeout = integerSetting("crypto.sast.sourceFallback.timeoutSeconds",
                    "CRYPTO_SAST_SOURCE_FALLBACK_TIMEOUT_SECONDS", 180);
            if (!process.waitFor(timeout, TimeUnit.SECONDS)) {
                process.destroyForcibly();
                return new BuildResult(false, "Java源码兜底编译超时，日志：" + logFile);
            }
            int successfulSources = sourceFiles.size();
            List<String> failedSources = new ArrayList<>();
            if (process.exitValue() != 0) {
                resetDirectory(classesDir);
                successfulSources = 0;
                Files.writeString(logFile, System.lineSeparator()
                                + "批量编译失败，开始逐文件隔离编译。" + System.lineSeparator(),
                        StandardCharsets.UTF_8, java.nio.file.StandardOpenOption.CREATE,
                        java.nio.file.StandardOpenOption.APPEND);
                int sourceIndex = 0;
                for (PreparedSource prepared : preparedSources) {
                    Path source = prepared.compiled();
                    Path singleArgsFile = workDir.resolve(String.format(Locale.ROOT,
                            "javac-%03d.args", ++sourceIndex));
                    List<String> singleArguments = new ArrayList<>(baseArguments);
                    singleArguments.add(argFileValue(source));
                    Files.write(singleArgsFile, singleArguments, StandardCharsets.UTF_8);
                    Files.writeString(logFile, System.lineSeparator() + "--- " + source + " ---"
                                    + System.lineSeparator(), StandardCharsets.UTF_8,
                            java.nio.file.StandardOpenOption.CREATE, java.nio.file.StandardOpenOption.APPEND);
                    Process singleProcess = new ProcessBuilder(javac, "@" + singleArgsFile.toAbsolutePath())
                            .directory(projectDir.toFile())
                            .redirectErrorStream(true)
                            .redirectOutput(ProcessBuilder.Redirect.appendTo(logFile.toFile()))
                            .start();
                    if (!singleProcess.waitFor(timeout, TimeUnit.SECONDS)) {
                        singleProcess.destroyForcibly();
                        failedSources.add(prepared.original().getFileName() + "（超时）");
                    } else if (singleProcess.exitValue() == 0) {
                        successfulSources++;
                    } else {
                        failedSources.add(prepared.original().getFileName().toString());
                    }
                }
                if (successfulSources == 0) {
                    return new BuildResult(false, "Java源码兜底批量及逐文件编译均失败，日志："
                            + logFile + "，末尾：" + tail(logFile));
                }
            }

            List<Path> classFiles;
            try (Stream<Path> files = Files.walk(classesDir)) {
                classFiles = files.filter(Files::isRegularFile)
                        .filter(path -> path.getFileName().toString().endsWith(".class"))
                        .toList();
            }
            if (classFiles.isEmpty()) {
                return new BuildResult(false, "Java源码兜底编译未产生class文件，日志：" + logFile);
            }
            Files.createDirectories(artifact.getParent());
            try (JarOutputStream jar = new JarOutputStream(Files.newOutputStream(artifact))) {
                for (Path classFile : classFiles) {
                    String entryName = classesDir.relativize(classFile).toString().replace('\\', '/');
                    jar.putNextEntry(new JarEntry(entryName));
                    Files.copy(classFile, jar);
                    jar.closeEntry();
                }
            }
            String partial = failedSources.isEmpty() ? "" : "；未编译文件：" + String.join(", ", failedSources);
            long renamed = preparedSources.stream().filter(PreparedSource::renamed).count();
            long adapted = preparedSources.stream().filter(PreparedSource::legacyApiAdapted).count();
            String normalization = (renamed == 0 && adapted == 0) ? ""
                    : "；分析副本规范化：文件名修复" + renamed + "个，API兼容或返回类型调整" + adapted + "个";
            return new BuildResult(true, "Java源码兜底编译成功：" + successfulSources + "/"
                    + sourceFiles.size() + " 个命中规则文件，生成 " + classFiles.size()
                    + " 个class，制品：" + artifact + normalization + partial
                    + (adapted > 0 ? "；ANALYSIS_COPY_ADAPTED：仅调整分析副本，需核对原始源码" : ""));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return new BuildResult(false, "Java源码兜底编译被中断");
        } catch (IOException e) {
            return new BuildResult(false, "Java源码兜底编译无法执行：" + e.getMessage());
        }
    }

    /**
     * javac requires a public top-level type to live in a same-named file. Uploads commonly rename a single
     * source to test_java.java, so compile a private normalized copy instead of rejecting the whole assessment.
     * The JJWT rewrites only bridge removed 0.9 method names to their 0.13 semantic equivalents; insecure
     * unsigned parsing remains unsigned and therefore still triggers the selected CrySL FORBIDDEN rules.
     */
    private static List<PreparedSource> prepareCompilationSources(List<Path> sources, Path normalizedRoot)
            throws IOException {
        resetDirectory(normalizedRoot);
        List<PreparedSource> prepared = new ArrayList<>();
        int index = 0;
        for (Path source : sources) {
            String content = Files.readString(source, StandardCharsets.UTF_8);
            String adapted = com.util.VoidReturnNormalizer.normalize(adaptLegacyJjwtSource(content));
            Matcher packageMatcher = JAVA_PACKAGE.matcher(adapted);
            String packageName = packageMatcher.find() ? packageMatcher.group(1) : "";
            Matcher typeMatcher = JAVA_PUBLIC_TYPE.matcher(adapted);
            String targetName = typeMatcher.find() ? typeMatcher.group(1) + ".java"
                    : source.getFileName().toString();
            Path sourceRoot = normalizedRoot.resolve(String.format(Locale.ROOT, "%03d", ++index));
            Path packageDir = packageName.isBlank() ? sourceRoot
                    : sourceRoot.resolve(packageName.replace('.', java.io.File.separatorChar));
            Path target = packageDir.resolve(targetName);
            Files.createDirectories(target.getParent());
            Files.writeString(target, adapted, StandardCharsets.UTF_8);
            prepared.add(new PreparedSource(source, target, sourceRoot.toAbsolutePath().normalize(),
                    !targetName.equals(source.getFileName().toString()), !adapted.equals(content)));
        }
        return prepared;
    }

    private static String adaptLegacyJjwtSource(String source) {
        StringBuilder output = new StringBuilder(source.length() + 64);
        String[] lines = source.split("(?<=\\n)", -1);
        for (String line : lines) {
            boolean legacyUnsignedClaims = line.contains("parseClaimsJwt(");
            boolean legacyUnsignedContent = line.contains("parseContentJwt(");
            boolean legacySignedClaims = line.contains("parseClaimsJws(");
            boolean legacySignedContent = line.contains("parseContentJws(");
            if (!(legacyUnsignedClaims || legacyUnsignedContent || legacySignedClaims || legacySignedContent)) {
                output.append(line);
                continue;
            }
            String adapted = adaptLegacySigningKey(line, source);
            adapted = adapted.replaceAll(
                    "Jwts\\s*\\.\\s*parser\\s*\\(\\s*\\)\\s*\\.\\s*parseClaimsJwt\\s*\\(",
                    "Jwts.parser().unsecured().build().parseUnsecuredClaims(");
            adapted = adapted.replaceAll(
                    "Jwts\\s*\\.\\s*parser\\s*\\(\\s*\\)\\s*\\.\\s*parseContentJwt\\s*\\(",
                    "Jwts.parser().unsecured().build().parseUnsecuredContent(");
            adapted = adapted.replaceAll(
                    "Jwts\\s*\\.\\s*parser\\s*\\(\\s*\\)\\s*\\.\\s*parseClaimsJws\\s*\\(",
                    "Jwts.parser().build().parseSignedClaims(");
            adapted = adapted.replaceAll(
                    "Jwts\\s*\\.\\s*parser\\s*\\(\\s*\\)\\s*\\.\\s*parseContentJws\\s*\\(",
                    "Jwts.parser().build().parseSignedContent(");
            adapted = adapted.replaceAll(
                    "(\\.setSigningKey\\([^\\r\\n;]*\\))\\s*\\.\\s*parseClaimsJws\\s*\\(",
                    "$1.build().parseSignedClaims(");
            adapted = adapted.replaceAll(
                    "(\\.setSigningKey\\([^\\r\\n;]*\\))\\s*\\.\\s*parseContentJws\\s*\\(",
                    "$1.build().parseSignedContent(");
            adapted = adapted.replaceAll(
                    "(\\.verifyWith\\([^\\r\\n;]*\\))\\s*\\.\\s*parseClaimsJws\\s*\\(",
                    "$1.build().parseSignedClaims(");
            adapted = adapted.replaceAll(
                    "(\\.verifyWith\\([^\\r\\n;]*\\))\\s*\\.\\s*parseContentJws\\s*\\(",
                    "$1.build().parseSignedContent(");
            adapted = adapted.replace(".parseClaimsJwt(", ".parseUnsecuredClaims(")
                    .replace(".parseContentJwt(", ".parseUnsecuredContent(")
                    .replace(".parseClaimsJws(", ".parseSignedClaims(")
                    .replace(".parseContentJws(", ".parseSignedContent(")
                    .replace(".getBody()", ".getPayload()");
            output.append(adapted);
        }
        return output.toString();
    }

    private static String adaptLegacySigningKey(String line, String fullSource) {
        Matcher call = Pattern.compile("\\.setSigningKey\\(\\s*([A-Za-z_$][A-Za-z0-9_$]*)\\s*\\)")
                .matcher(line);
        StringBuffer adapted = new StringBuffer();
        while (call.find()) {
            String variable = call.group(1);
            Pattern strongKeyDeclaration = Pattern.compile(
                    "\\b(?:SecretKey|PublicKey|javax\\.crypto\\.SecretKey|java\\.security\\.PublicKey)\\s+"
                            + Pattern.quote(variable) + "\\b");
            String replacement = strongKeyDeclaration.matcher(fullSource).find()
                    ? ".verifyWith(" + variable + ")" : call.group();
            call.appendReplacement(adapted, Matcher.quoteReplacement(replacement));
        }
        call.appendTail(adapted);
        return adapted.toString();
    }

    private static Path inferSourceRoot(Path source) {
        Path root = source.toAbsolutePath().normalize().getParent();
        try {
            Matcher matcher = JAVA_PACKAGE.matcher(Files.readString(source, StandardCharsets.UTF_8));
            if (matcher.find()) {
                int segments = matcher.group(1).split("\\.").length;
                for (int index = 0; index < segments && root != null; index++) root = root.getParent();
            }
        } catch (IOException ignored) {
            // The source's parent is still a valid fallback source root.
        }
        return root == null ? source.toAbsolutePath().normalize().getParent() : root;
    }

    private static void resetDirectory(Path directory) throws IOException {
        if (Files.exists(directory)) {
            try (Stream<Path> paths = Files.walk(directory)) {
                for (Path path : paths.sorted(Comparator.reverseOrder()).toList()) {
                    Files.deleteIfExists(path);
                }
            }
        }
        Files.createDirectories(directory);
    }

    private static String sourceCompilationClasspath(Path projectDir, String dependencyClasspath) {
        LinkedHashSet<String> entries = new LinkedHashSet<>();
        if (dependencyClasspath != null && !dependencyClasspath.isBlank()) {
            for (String entry : dependencyClasspath.split(Pattern.quote(java.io.File.pathSeparator))) {
                if (!entry.isBlank()) entries.add(entry);
            }
        }
        try (Stream<Path> files = Files.walk(projectDir, 5)) {
            files.filter(Files::isRegularFile)
                    .filter(path -> !isGeneratedAnalysisPath(path))
                    .filter(path -> path.getFileName().toString().toLowerCase(Locale.ROOT).endsWith(".jar"))
                    .limit(100)
                    .map(path -> path.toAbsolutePath().normalize().toString())
                    .forEach(entries::add);
        } catch (IOException ignored) {
            // Bundled SAST libraries remain available even if project jars cannot be enumerated.
        }
        return String.join(java.io.File.pathSeparator, entries);
    }

    private static String argFileValue(String value) {
        return "\"" + value.replace('\\', '/').replace("\"", "\\\"") + "\"";
    }

    private static String argFileValue(Path value) {
        return argFileValue(value.toAbsolutePath().normalize().toString());
    }

    private static String tail(Path logFile) {
        try {
            String content = Files.readString(logFile, StandardCharsets.UTF_8).trim();
            return content.length() <= 600 ? content : content.substring(content.length() - 600);
        } catch (IOException e) {
            return "无法读取编译日志";
        }
    }

    private static boolean isGeneratedAnalysisPath(Path path) {
        String normalized = path.toAbsolutePath().normalize().toString().replace('\\', '/').toLowerCase(Locale.ROOT);
        return normalized.contains("/.crypto-sast-reports/")
                || normalized.contains("/.crypto-sast-work/");
    }

    private List<Path> findArtifacts(Path projectDir) {
        if (!Files.isDirectory(projectDir)) {
            return List.of();
        }
        try (Stream<Path> paths = Files.walk(projectDir, 8, FileVisitOption.FOLLOW_LINKS)) {
            return paths.filter(Files::isRegularFile)
                    .filter(this::isApplicationJar)
                    .sorted(Comparator.comparingInt(this::artifactPriority)
                            .thenComparing(Path::toString))
                    .limit(MAX_ARTIFACTS)
                    .toList();
        } catch (IOException e) {
            log.warn("查找 Java 制品失败：{}", e.getMessage());
            return List.of();
        }
    }

    private boolean isApplicationJar(Path path) {
        String normalized = path.toString().replace('\\', '/').toLowerCase(Locale.ROOT);
        String name = path.getFileName().toString().toLowerCase(Locale.ROOT);
        if (!name.endsWith(".jar") || name.endsWith("-sources.jar") || name.endsWith("-javadoc.jar")
                || name.startsWith("original-")) {
            return false;
        }
        return (normalized.contains("/target/") || normalized.contains("/build/libs/"))
                && !normalized.contains("/target/dependency/")
                && !normalized.contains("/target/lib/");
    }

    private int artifactPriority(Path path) {
        String normalized = path.toString().replace('\\', '/').toLowerCase(Locale.ROOT);
        if (normalized.contains("/target/") && !normalized.contains("-with-dependencies")) {
            return 0;
        }
        return 1;
    }

    private List<CommercialCryptoSastResult.Finding> readCsv(Path csv, String ruleSet,
                                                              boolean commercialRule) throws IOException {
        List<CommercialCryptoSastResult.Finding> findings = new ArrayList<>();
        CSVFormat format = CSVFormat.DEFAULT.builder()
                .setDelimiter(';')
                .setHeader()
                .setSkipHeaderRecord(true)
                .build();
        try (Reader reader = Files.newBufferedReader(csv, StandardCharsets.UTF_8);
             CSVParser parser = format.parse(reader)) {
            for (CSVRecord row : parser) {
                findings.add(new CommercialCryptoSastResult.Finding(
                        value(row, "ErrorType"), value(row, "ViolatedRule"), value(row, "Class"),
                        value(row, "Method"), value(row, "Statement"), intValue(value(row, "LineNumber")),
                        value(row, "Message"), ruleSet, commercialRule));
            }
        }
        return findings;
    }

    private static String value(CSVRecord row, String column) {
        return row.isMapped(column) && row.isSet(column) ? row.get(column) : "";
    }

    private static int intValue(String value) {
        try {
            return Integer.parseInt(value);
        } catch (NumberFormatException ignored) {
            return -1;
        }
    }

    private static int riskLevel(String errorType) {
        if (errorType == null) {
            return 2;
        }
        return switch (errorType) {
            case "ForbiddenMethodError", "RequiredPredicateError", "AlternativeReqPredicateError", "ConstraintError" -> 1;
            case "TypestateError", "IncompleteOperationError" -> 2;
            default -> 2;
        };
    }

    private static int riskType(CommercialCryptoSastResult.Finding finding) {
        if (finding.isCommercialRule()) return 1;
        String text = String.join(" ", flatten(finding.getViolatedRule()), flatten(finding.getMessage()),
                flatten(finding.getStatement())).toLowerCase(Locale.ROOT);
        if (text.contains("jwt") || text.contains("authentication")) return 5;
        if (text.contains("tls") || text.contains("ssl") || text.contains("http")
                || text.contains("ldap") || text.contains("ftp") || text.contains("telnet")
                || text.contains("protocol")) return 3;
        return 2;
    }

    private static String buildDescription(CommercialCryptoSastResult.Finding finding) {
        ProblemDetail detail = diagnose(finding);
        String category = finding.isCommercialRule() ? finding.getAlgorithm() : finding.getStandardCategory();
        StringBuilder text = new StringBuilder("[").append(finding.getRuleSet()).append("][")
                .append(category).append("][CrySL/")
                .append(errorTypeText(finding.getErrorType())).append("] ")
                .append(detail.subject()).append("；实际：").append(detail.actual())
                .append("；要求：").append(detail.expected())
                .append("；原因：").append(detail.reason());
        text.append(" [").append(finding.getSourceLocation()).append(']');
        return text.toString();
    }

    private static String errorTypeText(String type) {
        if (type == null) {
            return "未知错误";
        }
        return switch (type) {
            case "ConstraintError" -> "参数约束违规";
            case "ForbiddenMethodError" -> "调用禁用方法";
            case "TypestateError" -> "API 调用顺序错误";
            case "RequiredPredicateError" -> "前置安全条件不满足";
            case "AlternativeReqPredicateError" -> "候选安全前置条件均不满足";
            case "IncompleteOperationError" -> "密码操作未完成";
            default -> type;
        };
    }

    private static Map<String, Integer> algorithmCounts(List<CommercialCryptoSastResult.Finding> findings) {
        Map<String, Integer> counts = new LinkedHashMap<>();
        for (Map.Entry<String, List<CommercialCryptoSastResult.Finding>> entry : groupByAlgorithm(findings).entrySet()) {
            counts.put(entry.getKey(), entry.getValue().size());
        }
        return counts;
    }

    private static List<CommercialCryptoSastResult.Finding> filterFindings(
            List<CommercialCryptoSastResult.Finding> findings, boolean commercial) {
        return findings.stream().filter(finding -> finding.isCommercialRule() == commercial).toList();
    }

    private static Map<String, Integer> ruleSetCounts(List<CommercialCryptoSastResult.Finding> findings) {
        Map<String, Integer> counts = new LinkedHashMap<>();
        if (nativeRulesEnabled()) {
            for (String ruleSet : List.of("SAST-JCA", "SAST-BouncyCastle",
                    "SAST-Tink")) {
                counts.put(ruleSet, 0);
            }
        }
        counts.put(SECURITY_RULE_SET_NAME, 0);
        counts.put(COMMERCIAL_RULE_SET_NAME, 0);
        for (CommercialCryptoSastResult.Finding finding : findings) {
            counts.merge(finding.getRuleSet(), 1, Integer::sum);
        }
        return counts;
    }

    private static Map<String, List<CommercialCryptoSastResult.Finding>> groupByRuleSet(
            List<CommercialCryptoSastResult.Finding> findings) {
        Map<String, List<CommercialCryptoSastResult.Finding>> grouped = new LinkedHashMap<>();
        for (CommercialCryptoSastResult.Finding finding : findings) {
            grouped.computeIfAbsent(finding.getRuleSet(), ignored -> new ArrayList<>()).add(finding);
        }
        return grouped;
    }

    private static Map<String, List<CommercialCryptoSastResult.Finding>> groupByAlgorithm(
            List<CommercialCryptoSastResult.Finding> findings) {
        Map<String, List<CommercialCryptoSastResult.Finding>> grouped = new LinkedHashMap<>();
        for (String algorithm : List.of("SM2", "SM3", "SM4", "ZUC", "通用国密参数")) {
            grouped.put(algorithm, new ArrayList<>());
        }
        for (CommercialCryptoSastResult.Finding finding : findings) {
            grouped.computeIfAbsent(finding.getAlgorithm(), ignored -> new ArrayList<>()).add(finding);
        }
        grouped.entrySet().removeIf(entry -> entry.getValue().isEmpty());
        return grouped;
    }

    private static String issueTypeSummary(List<CommercialCryptoSastResult.Finding> findings) {
        Map<String, Integer> counts = new LinkedHashMap<>();
        for (CommercialCryptoSastResult.Finding finding : findings) {
            counts.merge(errorTypeText(finding.getErrorType()), 1, Integer::sum);
        }
        return counts.entrySet().stream()
                .map(entry -> entry.getKey() + " " + entry.getValue() + " 项")
                .reduce((left, right) -> left + "、" + right).orElse("无");
    }

    private static String algorithmDescription(String algorithm) {
        return switch (algorithm) {
            case "SM2" -> "SM2 用于公钥加密、数字签名和密钥交换。重点检查密钥生成、随机数、用户标识和签名/加解密调用流程。";
            case "SM3" -> "SM3 是密码杂凑算法。重点检查输入数据是否先 update，再调用 doFinal/digest 完成摘要。";
            case "SM4" -> "SM4 是 128 位分组密码。重点检查 16 字节密钥、明确的工作模式/填充方式、初始化以及加解密调用顺序。";
            case "ZUC" -> "ZUC 是祖冲之序列密码。重点检查密钥和 IV 长度、参数封装以及 init 后再处理数据。";
            default -> "该问题来自多个国密算法共用的密钥、IV、随机数或参数封装类，现有静态上下文不足以唯一归属某个算法。";
        };
    }

    private static ProblemDetail diagnose(CommercialCryptoSastResult.Finding finding) {
        String type = finding.getErrorType() == null ? "" : finding.getErrorType();
        String algorithm = finding.isCommercialRule() ? finding.getAlgorithm() : finding.getStandardCategory();
        String message = flatten(finding.getMessage());
        String subject;
        String actual;
        String expected;
        String reason;

        switch (type) {
            case "ConstraintError" -> {
                String constraint = extract(message, "Constraint \\\"([^\\\"]+)\\\"", 1, "规则中的参数约束");
                String parameter = extract(message, "\\((key|iv|id|random|data|input|algorithm|transformation)\\)", 1,
                        extract(constraint, "length\\[([^]]+)]", 1,
                                extract(constraint, "^([A-Za-z0-9_]+)\\s+in\\s+\\{", 1, "参数")));
                if (constraint.contains("keysize") && (message.contains("(keysize) with value")
                        || constraint.matches(".*=>\\s*keysize\\s*(>=|in).*"))) {
                    parameter = "keysize";
                }
                String rawValue = extract(message, "Value (.+?) in class", 1,
                        extract(message, "with value \\\"([^\\\"]+)\\\"", 1,
                                extract(message, "\\\\?\\\"([^\\\"]+)\\\\?\\\" violates the constraint", 1,
                                        "无法从静态分析结果确定具体值")));
                subject = parameterText(parameter);
                actual = actualValueText(rawValue);
                expected = constraintText(constraint);
                reason = subject + "的静态取值不满足约束 `" + constraint + "`";
            }
            case "TypestateError" -> {
                String called = extract(message, "Unexpected call to method \\\"([^\\\"]+)\\\"", 1, "当前方法");
                String allowed = extract(message, "Expected a call to one of the following methods \\{([^}]*)}", 1,
                        "CrySL 状态机允许的下一步方法");
                subject = called + " 调用顺序";
                actual = "在对象尚未进入允许状态时调用了 `" + called + "`";
                expected = "当前状态应先调用以下方法之一：`" + allowed + "`";
                reason = "对象的实际 API 调用序列没有匹配 CrySL EVENTS/ORDER 定义的状态机";
            }
            case "ForbiddenMethodError" -> {
                String signature = extract(message, "forbidden method <([^>]+)>", 1,
                        finding.getStatement());
                subject = "禁用方法调用";
                actual = "代码调用了 `" + signature + "`";
                expected = "该方法被 CrySL FORBIDDEN 规则明确禁止，应使用规则允许的构造器或替代 API";
                reason = "该调用可能隐藏关键模式/参数选择，或者属于已弃用、容易误用的接口";
            }
            case "RequiredPredicateError", "AlternativeReqPredicateError" -> {
                String ordinal = extract(message, "(First|Second|Third|Fourth) parameter", 1,
                        message.toLowerCase(Locale.ROOT).startsWith("return value") ? "返回值" : "相关");
                String predicate = extract(message, "generated as (.+)$", 1, "所需安全谓词");
                subject = ordinalText(ordinal) + "参数的来源/生成过程";
                actual = "传入对象未被证明满足安全谓词 `" + predicate + "`";
                expected = "该参数必须由能够产生 `" + predicate + "` 谓词的合规构造或初始化流程生成";
                reason = "前序对象存在参数约束或调用流程错误，安全谓词无法传播到当前密码操作";
            }
            case "IncompleteOperationError" -> {
                String allowed = extract(message, "Expected call to one of the methods \\{([^}]*)}", 1,
                        "签名、验签、加密、解密或密钥初始化方法");
                subject = "密码对象生命周期";
                actual = "创建了密码对象，但分析路径结束前没有完成实际密码操作";
                expected = "至少完成以下操作之一：`" + allowed + "`";
                reason = "对象只被构造或配置，没有到达 CrySL 状态机的接受状态";
            }
            default -> {
                subject = "CrySL 规则使用";
                actual = message;
                expected = "满足规则中定义的事件顺序、参数约束和安全谓词";
                reason = "扫描器检测到未分类的 CrySL 规则违规";
            }
        }

        return new ProblemDetail(subject, actual, expected, reason,
                securityImpact(algorithm, type), remediation(algorithm, type));
    }

    private static String parameterText(String parameter) {
        return switch (parameter == null ? "" : parameter.toLowerCase(Locale.ROOT)) {
            case "key" -> "密钥参数 key";
            case "keysize" -> "密钥长度（位）";
            case "iv" -> "初始向量参数 iv";
            case "id" -> "用户标识参数 id";
            case "random" -> "安全随机数参数 random";
            case "data", "input" -> "输入数据参数 " + parameter;
            case "algorithm" -> "算法名称参数 algorithm";
            case "transformation" -> "密码变换参数 transformation";
            default -> parameter == null || parameter.isBlank() ? "参数" : "参数 " + parameter;
        };
    }

    private static String actualValueText(String rawValue) {
        Matcher byteArray = Pattern.compile("newarray \\(byte\\)\\[(\\d+)]").matcher(rawValue);
        if (byteArray.find()) {
            int bytes = Integer.parseInt(byteArray.group(1));
            return "检测到 `byte[" + bytes + "]`，即 " + bytes + " 字节（" + (bytes * 8) + " 位）";
        }
        return "静态分析提取值：`" + rawValue + "`";
    }

    private static String constraintText(String constraint) {
        Matcher length = Pattern.compile("length\\[([^]]+)]\\s*(>=|<=|==|>|<)\\s*(\\d+)").matcher(constraint);
        if (length.find()) {
            String parameter = parameterText(length.group(1));
            int bytes = Integer.parseInt(length.group(3));
            return parameter + "长度必须 " + operatorText(length.group(2)) + " " + bytes
                    + " 字节（" + (bytes * 8) + " 位），原始约束：`" + constraint + "`";
        }
        Matcher allowed = Pattern.compile("([A-Za-z0-9_]+)\\s+in\\s+\\{([^}]*)}").matcher(constraint);
        if (allowed.find()) {
            return parameterText(allowed.group(1)) + "必须属于允许集合：`{" + allowed.group(2)
                    + "}`，原始约束：`" + constraint + "`";
        }
        return "必须满足 CrySL 约束：`" + constraint + "`";
    }

    private static String operatorText(String operator) {
        return switch (operator) {
            case ">=" -> "大于或等于";
            case "<=" -> "小于或等于";
            case "==" -> "等于";
            case ">" -> "大于";
            case "<" -> "小于";
            default -> operator;
        };
    }

    private static String ordinalText(String ordinal) {
        return switch (ordinal) {
            case "First" -> "第一个";
            case "Second" -> "第二个";
            case "Third" -> "第三个";
            case "Fourth" -> "第四个";
            case "返回值" -> "返回值";
            default -> ordinal;
        };
    }

    private static String securityImpact(String algorithm, String errorType) {
        if ("ConstraintError".equals(errorType)) {
            return switch (algorithm) {
                case "SM4" -> "SM4 标准密钥长度为 128 位；长度错误会导致初始化失败、非标准实现或有效安全强度不足";
                case "ZUC" -> "密钥或 IV 长度错误会导致 ZUC 初始化不符合算法规范，破坏密钥流的安全前提";
                case "SM2" -> "参数不符合 SM2 规范可能造成签名、加密或密钥交换结果不可验证或安全性下降";
                default -> "参数不符合国密算法定义，可能导致运行失败、非标准结果或安全强度下降";
            };
        }
        if ("TypestateError".equals(errorType)) {
            return "跳过初始化或数据输入步骤可能导致运行异常、处理空数据，或让密码操作处于未定义/非预期状态";
        }
        if ("RequiredPredicateError".equals(errorType) || "AlternativeReqPredicateError".equals(errorType)) {
            return "当前操作依赖的密钥、IV 或随机数没有经过合规生成流程，无法证明其长度、随机性和来源安全";
        }
        if ("ForbiddenMethodError".equals(errorType)) {
            return "禁用接口通常隐藏安全关键参数或已被替代，继续使用会增加弱模式、默认值或兼容性风险";
        }
        if ("IncompleteOperationError".equals(errorType)) {
            return "密码对象未完成预期操作，可能表示安全功能未真正生效，或业务路径遗漏了签名、验签、加解密步骤";
        }
        return "违反 CrySL 规则意味着当前代码无法证明满足国密 API 的安全使用约束";
    }

    private static String extract(String text, String regex, int group, String fallback) {
        if (text != null) {
            Matcher matcher = Pattern.compile(regex, Pattern.CASE_INSENSITIVE).matcher(text);
            if (matcher.find()) {
                return matcher.group(group).trim();
            }
        }
        return fallback;
    }

    private static String remediation(String algorithm, String errorType) {
        String base = switch (errorType == null ? "" : errorType) {
            case "ConstraintError" -> "按规则修正密钥、IV、用户标识等参数的长度或取值";
            case "ForbiddenMethodError" -> "停止使用该禁用/已弃用方法，改用规则允许的显式构造或 API";
            case "TypestateError" -> "按照规则状态机补齐初始化、update、final 等调用并调整顺序";
            case "RequiredPredicateError", "AlternativeReqPredicateError" -> "使用合规密钥生成器、安全随机数或参数构造流程产生输入对象";
            case "IncompleteOperationError" -> "完成签名、验签、加密、解密或密钥初始化操作，不要只创建对象";
            default -> "根据 CrySL 规则修正 API 使用方式";
        };
        return switch (algorithm) {
            case "SM3" -> base + "；确保摘要前已输入待计算数据";
            case "SM4" -> base + "；SM4 密钥应为 16 字节，并明确选择安全模式和 IV";
            case "ZUC" -> base + "；ZUC-128 密钥和 IV 应满足规则规定的 16 字节要求";
            case "SM2" -> base + "；密钥、随机数和签名/加解密流程应由合规 SM2 API 生成并完整使用";
            default -> base + "；结合调用该参数对象的上层算法继续确认归属";
        };
    }

    private record ProblemDetail(String subject, String actual, String expected,
                                 String reason, String impact, String remediation) {
    }

    private static String statusText(CommercialCryptoSastResult.Status status) {
        return switch (status) {
            case SUCCESS -> "完成";
            case SKIPPED -> "跳过（测评不完整）";
            case FAILED -> "失败（测评不完整）";
        };
    }

    private static Path resolveReportRoot(Path projectDir) {
        String configured = setting("crypto.sast.report.dir", "CRYPTO_SAST_REPORT_DIR", "");
        if (!configured.isBlank()) {
            return Paths.get(configured).toAbsolutePath().normalize();
        }
        return projectDir.resolve(".crypto-sast-reports").toAbsolutePath().normalize();
    }

    private static String defaultJavaExecutable() {
        Path preferred = Paths.get("D:\\jdk\\bin\\java.exe");
        if (Files.isRegularFile(preferred)) {
            return preferred.toString();
        }
        Path current = Paths.get(System.getProperty("java.home"), "bin",
                System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win") ? "java.exe" : "java");
        return current.toString();
    }

    private static String defaultJavacExecutable() {
        Path preferred = Paths.get("D:\\jdk\\bin\\javac.exe");
        if (Files.isRegularFile(preferred)) {
            return preferred.toString();
        }
        Path current = Paths.get(System.getProperty("java.home"), "bin",
                System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win") ? "javac.exe" : "javac");
        return current.toString();
    }

    private static Path resolveRuntimeRoot() {
        String configured = setting("crypto.sast.runtime.dir", "CRYPTO_SAST_RUNTIME_DIR", "");
        if (!configured.isBlank()) {
            return Paths.get(configured).toAbsolutePath().normalize();
        }

        Path workingDirectory = Paths.get(System.getProperty("user.dir", ".")).toAbsolutePath().normalize();
        List<Path> candidates = new ArrayList<>();
        candidates.add(workingDirectory.resolve(Paths.get("java-analyzer", "sast")));
        if (workingDirectory.getParent() != null) {
            candidates.add(workingDirectory.getParent().resolve(Paths.get("java-analyzer", "sast")));
        }
        candidates.add(Paths.get("E:\\ideal\\project\\crypto\\java-analyzer\\sast"));
        for (Path candidate : candidates) {
            Path scanner = candidate.resolve(Paths.get("bin",
                    "HeadlessJavaScanner-5.0.2-SNAPSHOT-jar-with-dependencies.jar"));
            if (Files.isRegularFile(scanner) && Files.isDirectory(candidate.resolve("rules"))) {
                return candidate.toAbsolutePath().normalize();
            }
        }
        return null;
    }

    private static List<RuleSetConfig> resolveRuleSets(Path runtimeRoot) {
        List<RuleSetConfig> result = new ArrayList<>();
        if (runtimeRoot != null) {
            Path rulesRoot = runtimeRoot.resolve("rules");
            if (nativeRulesEnabled()) {
                Path sastRoot = settingPath("crypto.sast.rules.sast.dir", "CRYPTO_SAST_NATIVE_RULES_DIR",
                        rulesRoot.resolve("sast").toString());
                addRuleSet(result, "SAST-JCA", sastRoot.resolve("JavaCryptographicArchitecture"), false);
                addRuleSet(result, "SAST-BouncyCastle", sastRoot.resolve("BouncyCastle"), false);
                addRuleSet(result, "SAST-Tink", sastRoot.resolve("Tink"), false);
            }

            addRuleSet(result, SECURITY_RULE_SET_NAME, rulesRoot.resolve("security"), false);

            String commercialFallback = Files.isDirectory(rulesRoot.resolve("commercial"))
                    ? rulesRoot.resolve("commercial").toString() : rulesRoot.toString();
            Path commercial = settingPath("crypto.sast.rules.commercial.dir", "CRYPTO_SAST_COMMERCIAL_RULES_DIR",
                    setting("crypto.sast.rules.dir", "CRYPTO_SAST_RULES_DIR", commercialFallback));
            addRuleSet(result, COMMERCIAL_RULE_SET_NAME, commercial, true);
            return result;
        }

        Path sourceRoot = Paths.get(DEFAULT_SAST_ROOT, "Crypto-API-Rules-master");
        if (nativeRulesEnabled()) {
            addRuleSet(result, "SAST-JCA", sourceRoot.resolve(Paths.get("JavaCryptographicArchitecture", "src")), false);
            addRuleSet(result, "SAST-BouncyCastle", sourceRoot.resolve(Paths.get("BouncyCastle", "src")), false);
            addRuleSet(result, "SAST-Tink", sourceRoot.resolve(Paths.get("Tink", "src")), false);
        }
        addRuleSet(result, COMMERCIAL_RULE_SET_NAME,
                sourceRoot.resolve(Paths.get("ChineseCommercialCryptography", "src")), true);
        return result;
    }

    private static boolean nativeRulesEnabled() {
        return booleanSetting("crypto.sast.native.enabled", "CRYPTO_SAST_NATIVE_ENABLED", true);
    }

    private static void addRuleSet(List<RuleSetConfig> target, String name, Path path, boolean commercial) {
        if (!Files.isDirectory(path)) {
            return;
        }
        try (Stream<Path> files = Files.list(path)) {
            if (files.anyMatch(file -> Files.isRegularFile(file)
                    && file.getFileName().toString().toLowerCase(Locale.ROOT).endsWith(".crysl"))) {
                target.add(new RuleSetConfig(name, path.toAbsolutePath().normalize(), commercial));
            }
        } catch (IOException e) {
            log.warn("无法读取 CrySL 规则集 {}：{}", path, e.getMessage());
        }
    }

    private static JavaImportFilter inspectJavaImports(Path projectDir, List<RuleSetConfig> ruleSets) {
        List<RuleSpec> ruleSpecs = new ArrayList<>();
        for (RuleSetConfig ruleSet : ruleSets) {
            try (Stream<Path> files = Files.walk(ruleSet.path())) {
                files.filter(Files::isRegularFile)
                        .filter(path -> path.getFileName().toString().toLowerCase(Locale.ROOT).endsWith(".crysl"))
                        .forEach(path -> {
                            try {
                                Matcher matcher = CRYSL_SPEC.matcher(Files.readString(path, StandardCharsets.UTF_8));
                                if (matcher.find()) {
                                    ruleSpecs.add(new RuleSpec(ruleSet.name(), path, matcher.group(1)));
                                }
                            } catch (IOException e) {
                                log.debug("读取CrySL SPEC失败 {}：{}", path, e.getMessage());
                            }
                        });
            } catch (IOException e) {
                log.warn("遍历CrySL规则失败 {}：{}", ruleSet.path(), e.getMessage());
            }
        }
        Map<String, Set<String>> classSpecs = new LinkedHashMap<>();
        Map<String, Path> sourceFilesByClass = new LinkedHashMap<>();
        Map<String, Set<Path>> selectedRules = new LinkedHashMap<>();
        int discovered = 0;
        try (Stream<Path> files = Files.walk(projectDir)) {
            List<Path> javaFiles = files.filter(Files::isRegularFile)
                    .filter(path -> path.getFileName().toString().toLowerCase(Locale.ROOT).endsWith(".java"))
                    .filter(path -> !isGeneratedAnalysisPath(path))
                    .filter(path -> !path.toString().toLowerCase(Locale.ROOT).matches(
                            ".*[\\\\/](target|build|out|\\.git)[\\\\/].*"))
                    .toList();
            discovered = javaFiles.size();
            for (Path javaFile : javaFiles) {
                String source;
                try {
                    source = Files.readString(javaFile, StandardCharsets.UTF_8);
                } catch (IOException e) {
                    continue;
                }
                Set<String> imports = new LinkedHashSet<>();
                Matcher importMatcher = JAVA_IMPORT.matcher(source);
                while (importMatcher.find()) imports.add(importMatcher.group(1));
                List<RuleSpec> directlyMatchedRules = ruleSpecs.stream()
                        .filter(rule -> imports.stream().anyMatch(imported ->
                                importMatchesSpec(imported, rule.spec())))
                        .toList();
                Set<String> securityFamilies = directlyMatchedRules.stream()
                        .filter(rule -> SECURITY_RULE_SET_NAME.equals(rule.ruleSetName()))
                        .map(rule -> libraryFamily(rule.spec()))
                        .collect(java.util.stream.Collectors.toCollection(LinkedHashSet::new));
                List<RuleSpec> matchedRules = ruleSpecs.stream()
                        .filter(rule -> directlyMatchedRules.contains(rule)
                                || (SECURITY_RULE_SET_NAME.equals(rule.ruleSetName())
                                && securityFamilies.contains(libraryFamily(rule.spec()))))
                        .toList();
                if (matchedRules.isEmpty()) continue;
                Matcher packageMatcher = JAVA_PACKAGE.matcher(source);
                String packageName = packageMatcher.find() ? packageMatcher.group(1) : "";
                Matcher publicTypeMatcher = JAVA_PUBLIC_TYPE.matcher(source);
                String simpleName = publicTypeMatcher.find() ? publicTypeMatcher.group(1)
                        : javaFile.getFileName().toString().replaceFirst("\\.java$", "");
                String className = packageName.isBlank() ? simpleName : packageName + "." + simpleName;
                sourceFilesByClass.put(className, javaFile.toAbsolutePath().normalize());
                Set<String> allowedSpecs = classSpecs.computeIfAbsent(className, ignored -> new LinkedHashSet<>());
                for (RuleSpec rule : matchedRules) {
                    allowedSpecs.add(rule.spec());
                    selectedRules.computeIfAbsent(rule.ruleSetName(), ignored -> new LinkedHashSet<>())
                            .add(rule.path());
                }
            }
        } catch (IOException e) {
            log.warn("Java import预过滤失败：{}", e.getMessage());
        }
        Map<String, List<Path>> immutableSelected = new LinkedHashMap<>();
        selectedRules.forEach((name, paths) -> immutableSelected.put(name, List.copyOf(paths)));
        return new JavaImportFilter(discovered, classSpecs, immutableSelected, sourceFilesByClass);
    }

    private static boolean importMatchesSpec(String imported, String spec) {
        if (imported.endsWith(".*")) {
            return spec.startsWith(imported.substring(0, imported.length() - 1));
        }
        if (imported.equals(spec)) return true;
        int lastDot = imported.lastIndexOf('.');
        return lastDot > 0 && imported.substring(0, lastDot).equals(spec);
    }

    private static String libraryFamily(String qualifiedName) {
        for (String prefix : List.of("io.jsonwebtoken", "com.auth0.jwt", "com.nimbusds",
                "javax.net.ssl", "org.apache.commons.net.ftp", "org.apache.commons.net.telnet")) {
            if (qualifiedName.equals(prefix) || qualifiedName.startsWith(prefix + ".")) {
                return prefix;
            }
        }
        int lastDot = qualifiedName.lastIndexOf('.');
        return lastDot > 0 ? qualifiedName.substring(0, lastDot) : qualifiedName;
    }

    private static String defaultDependencyClasspath(Path runtimeRoot) {
        if (runtimeRoot != null) {
            Path lib = runtimeRoot.resolve("lib");
            if (Files.isDirectory(lib)) {
                try (Stream<Path> files = Files.walk(lib, 3)) {
                    String bundledClasspath = files.filter(Files::isRegularFile)
                            .filter(file -> file.getFileName().toString().toLowerCase(Locale.ROOT).endsWith(".jar"))
                            .map(Path::toString)
                            .reduce((left, right) -> left + java.io.File.pathSeparator + right).orElse("");
                    if (!bundledClasspath.isBlank()) {
                        return bundledClasspath;
                    }
                } catch (IOException e) {
                    log.warn("无法读取 SAST 依赖目录 {}：{}", lib, e.getMessage());
                }
            }
        }
        Path repository = Paths.get(System.getProperty("user.home"), ".m2", "repository");
        List<Path> jars = List.of(
                repository.resolve(Paths.get("org", "bouncycastle", "bcprov-jdk18on", "1.85", "bcprov-jdk18on-1.85.jar")),
                repository.resolve(Paths.get("cn", "hutool", "hutool-crypto", "5.8.48", "hutool-crypto-5.8.48.jar")),
                repository.resolve(Paths.get("cn", "hutool", "hutool-core", "5.8.48", "hutool-core-5.8.48.jar"))
        );
        return jars.stream().filter(Files::isRegularFile).map(Path::toString)
                .reduce((left, right) -> left + java.io.File.pathSeparator + right).orElse("");
    }

    private static Path settingPath(String property, String environment, String fallback) {
        return Paths.get(setting(property, environment, fallback)).toAbsolutePath().normalize();
    }

    private static double elapsedSeconds(long startedNanos) {
        return Math.round((System.nanoTime() - startedNanos) / 1_000_000.0) / 1000.0;
    }

    private static void finishTimings(CommercialCryptoSastResult result, Map<String, Double> timings,
                                      long totalStarted) {
        timings.put("totalSeconds", elapsedSeconds(totalStarted));
        result.getTimings().putAll(timings);
    }

    private static void setSourceStats(CommercialCryptoSastResult result, JavaImportFilter importFilter) {
        result.setSourceFilesDiscovered(importFilter.discoveredFiles());
        result.setSourceFilesMatched(importFilter.eligibleClasses().size());
    }

    private static String setting(String property, String environment, String fallback) {
        String value = System.getProperty(property);
        if (value == null || value.isBlank()) {
            value = System.getenv(environment);
        }
        return value == null || value.isBlank() ? fallback : value.trim();
    }

    private static boolean booleanSetting(String property, String environment, boolean fallback) {
        return Boolean.parseBoolean(setting(property, environment, Boolean.toString(fallback)));
    }

    private static Integer integerSetting(String property, String environment, int fallback) {
        try {
            return Integer.parseInt(setting(property, environment, Integer.toString(fallback)));
        } catch (NumberFormatException ignored) {
            return fallback;
        }
    }

    private static String safeFileName(String value) {
        if (COMMERCIAL_RULE_SET_NAME.equals(value)) {
            return "Commercial-Crypto";
        }
        return value.replaceAll("[^a-zA-Z0-9._-]", "_");
    }

    private static String flatten(String value) {
        return value == null ? "" : value.replace("\\n", " ").replace("\\t", " ")
                .replace('\r', ' ').replace('\n', ' ').replaceAll("\\s+", " ").trim();
    }

    private static String markdown(String value) {
        return flatten(value).replace("|", "\\|").replace("`", "'");
    }

    private static String limit(String value, int maxLength) {
        if (value == null || value.length() <= maxLength) {
            return value;
        }
        return value.substring(0, Math.max(0, maxLength - 1)) + "…";
    }

    private record ScanExecution(boolean success, String message) {
    }

    private record BuildResult(boolean success, String message) {
    }

    private record PreparedSource(Path original, Path compiled, Path sourceRoot,
                                  boolean renamed, boolean legacyApiAdapted) {
    }

    private record RuleSetConfig(String name, Path path, boolean commercial) {
    }

    private record RuleSpec(String ruleSetName, Path path, String spec) {
    }

    private record JavaImportFilter(int discoveredFiles, Map<String, Set<String>> classSpecs,
                                    Map<String, List<Path>> selectedRulesBySet,
                                    Map<String, Path> sourceFilesByClass) {
        Set<String> eligibleClasses() {
            return classSpecs.keySet();
        }

        List<Path> selectedRules(String ruleSetName) {
            return selectedRulesBySet.getOrDefault(ruleSetName, List.of());
        }

        int selectedRuleCount() {
            return selectedRulesBySet.values().stream().mapToInt(List::size).sum();
        }

        List<Path> eligibleSourceFiles() {
            return sourceFilesByClass.values().stream().distinct().toList();
        }

        boolean matchesFinding(CommercialCryptoSastResult.Finding finding) {
            String className = finding.getClassName();
            if (className == null || className.isBlank()) return false;
            Map.Entry<String, Set<String>> owner = classSpecs.entrySet().stream()
                    .filter(entry -> className.equals(entry.getKey())
                            || className.startsWith(entry.getKey() + "$")
                            || className.endsWith("." + entry.getKey()))
                    .findFirst().orElse(null);
            if (owner == null) return false;
            String violatedRule = finding.getViolatedRule();
            if (violatedRule == null || violatedRule.isBlank()) return false;
            return owner.getValue().stream().anyMatch(spec ->
                    violatedRule.equals(spec) || violatedRule.endsWith("." + spec)
                            || spec.endsWith("." + violatedRule) || violatedRule.contains(spec));
        }
    }
}
