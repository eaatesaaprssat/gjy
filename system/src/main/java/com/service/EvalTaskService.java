package com.service;

import com.entity.BizSystem;
import com.entity.EvalReportRecord;
import com.entity.EvalTask;
import com.entity.RiskAlarm;
import com.mapper.BizSystemMapper;
import com.mapper.EvalReportMapper;
import com.mapper.EvalTaskMapper;
import com.mapper.RiskAlarmMapper;
import com.util.CodeLanguageUtil;
import com.util.UploadStorageUtil;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

@Service
@org.springframework.context.annotation.DependsOn("taskEvidenceSchema")
public class EvalTaskService implements org.springframework.beans.factory.InitializingBean, org.springframework.beans.factory.DisposableBean {
    private static final Logger log = LoggerFactory.getLogger(EvalTaskService.class);
    private final java.util.concurrent.ThreadPoolExecutor executor = new java.util.concurrent.ThreadPoolExecutor(
            2, 2, 0, java.util.concurrent.TimeUnit.SECONDS,
            new java.util.concurrent.ArrayBlockingQueue<>(20),
            new org.springframework.scheduling.concurrent.CustomizableThreadFactory("evaluation-"));

    @Override
    public void afterPropertiesSet() {
        int recovered = evalTaskMapper.recoverInterruptedTasks();
        if (recovered > 0) log.warn("已将{}个服务重启中断的测评任务标记为失败，可重新执行", recovered);
    }

    @Override
    public void destroy() {
        executor.shutdownNow();
    }

    @Autowired
    private EvalTaskMapper evalTaskMapper;
    @Autowired
    private BizSystemMapper bizSystemMapper;
    @Autowired
    private RiskAlarmMapper riskAlarmMapper;
    @Autowired
    private EvalReportMapper evalReportMapper;
    @Autowired
    private PythonCryptoAnalysisService pythonCryptoAnalysisService;
    @Autowired
    private CppCryptoAnalysisService cppCryptoAnalysisService;
    @Autowired
    private CommercialCryptoSastService commercialCryptoSastService;
    @Autowired
    private JavaSecurityFlowAnalysisService javaSecurityFlowAnalysisService;

    @Autowired private BizSystemService bizSystemService;
    @Autowired private org.springframework.transaction.PlatformTransactionManager transactionManager;

    public List<EvalTask> getAllTask() {
        List<EvalTask> tasks = evalTaskMapper.selectAllTask();
        for (EvalTask task : tasks) {
            resolveCatalogSnapshot(task);
        }
        return tasks;
    }

    private void resolveCatalogSnapshot(EvalTask task) {
        if (task.getCatalogConnected() != null) return;
        BizSystem system = task.getBizSystem();
        BizSystem config = system == null ? null : bizSystemMapper.selectLatestCatalogByName(system.getSystemName());
        boolean connected = config != null && config.getCreateTime() != null && task.getCreateTime() != null
                && config.getCreateTime().before(task.getCreateTime()) && bizSystemService.hasCatalog(system);
        task.setCatalogConnected(connected);
    }

    @org.springframework.transaction.annotation.Transactional
    public int addTask(EvalTask task) {
        if (task.getTaskName() == null || task.getTaskName().isBlank()) {
            throw new IllegalArgumentException("请输入任务名称");
        }
        task.setTaskName(task.getTaskName().trim());
        if (task.getTaskName().length() > 100) {
            throw new IllegalArgumentException("任务名称不能超过100个字符");
        }
        bizSystemMapper.lockOwner();
        if (taskNameExists(task.getTaskName())) {
            throw new IllegalArgumentException("该任务名称已存在，请使用其他名称");
        }
        BizSystem system = task.getSystemId() == null ? null :
                bizSystemMapper.lockSystem(task.getSystemId());
        if (!hasUploadedSource(system)) {
            throw new IllegalArgumentException("请先上传业务系统源码或 SQL 初始化文件，再新建测评任务");
        }
        task.setCatalogConnected(bizSystemService.hasCatalog(system));
        return evalTaskMapper.insertTask(task);
    }

    public boolean taskNameExists(String name) {
        return name != null && !name.isBlank() && evalTaskMapper.countSameName(name.trim()) > 0;
    }

    @org.springframework.transaction.annotation.Transactional
    public int deleteTask(Integer id) {
        EvalTask task = evalTaskMapper.selectTaskById(id);
        if (task == null) return 0;
        bizSystemMapper.lockSystem(task.getSystemId());
        task = evalTaskMapper.lockTask(id);
        if (task == null) return 0;
        if (Integer.valueOf(1).equals(task.getTaskStatus())) {
            throw new IllegalStateException("任务正在执行中，请完成后再删除");
        }
        riskAlarmMapper.deleteByTaskId(id);
        evalReportMapper.deleteByTaskId(id);
        int rows = evalTaskMapper.deleteTask(id);

        return rows;
    }

    public EvaluateResult runEvaluate(Integer taskId) {
        return executeEvaluation(prepareEvaluation(taskId));
    }

    public void startEvaluate(Integer taskId, com.entity.SysUser user) {
        if (user == null || !Integer.valueOf(com.security.UserContext.ownerId()).equals(user.getId())) {
            throw new SecurityException("业务账户未登录");
        }
        PreparedEvaluation prepared = prepareEvaluation(taskId);
        // Workers need their own account context after the HTTP request has ended.
        com.entity.SysUser owner = new com.entity.SysUser();
        owner.setId(user.getId());
        owner.setRoleType(4);
        try {
            executor.execute(() -> {
                com.security.UserContext.set(owner);
                try {
                    executeEvaluation(prepared);
                } catch (Exception e) {
                    log.error("后台测评任务{}执行失败", taskId, e);
                } finally {
                    com.security.UserContext.clear();
                }
            });
        } catch (java.util.concurrent.RejectedExecutionException e) {
            markTaskFailed(prepared.task());
            throw new IllegalStateException("当前测评任务较多，请稍后重试", e);
        }
    }

    public Map<String, Object> getEvaluationStatus(Integer taskId) {
        EvalTask task = evalTaskMapper.selectTaskById(taskId);
        if (task == null) throw new IllegalArgumentException("测评任务不存在");
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("taskId", taskId);
        result.put("taskStatus", task.getTaskStatus());
        result.put("finishTime", task.getFinishTime() == null ? null : task.getFinishTime().getTime());
        result.put("success", task.getTaskStatus() == 2);
        result.put("type", task.getTaskStatus() == 3 ? "error" : "success");
        result.put("msg", task.getTaskStatus() == 3 ? (task.getFailureMessage() == null ? "测评执行失败，请重试" : task.getFailureMessage()) : "任务正在后台执行，可切换页面");
        if (task.getTaskStatus() == 2) {
            EvalReportRecord report = evalReportMapper.selectByTaskId(taskId);
            if (report == null) throw new IllegalStateException("测评报告暂不可用");
            result.put("riskCount", report.getRiskCount());
            result.put("reportUrl", "/evalReport/detail?taskId=" + taskId);
            result.put("type", "success");
            result.put("msg", "测评完成，共发现 " + report.getRiskCount() + " 条风险，具体执行结果见报告");
        }
        return result;
    }

    private record PreparedEvaluation(EvalTask task, BizSystem system, Path codePath, Path catalog,
                                      CodeLanguageUtil.LanguageProfile profile, long started, double detectionSeconds) {}

    private PreparedEvaluation prepareEvaluation(Integer taskId) {
        long evaluationStarted = System.nanoTime();
        log.info("开始执行测评，任务ID：{}", taskId);

        EvalTask task = evalTaskMapper.selectTaskById(taskId);
        if (task == null) {
            throw new RuntimeException("测评任务不存在");
        }
        if (task.isDemo()) {
            throw new IllegalStateException("演示任务仅供查看，无法执行");
        }
        if (task.getTaskStatus() != null && task.getTaskStatus() == 2) {
            throw new RuntimeException("该任务已完成测评，不可重复执行");
        }
        if (task.getTaskStatus() != null && task.getTaskStatus() == 1) {
            throw new RuntimeException("任务正在执行中，请稍后再试");
        }

        BizSystem sys = task.getBizSystem();
        if (sys == null) {
            throw new RuntimeException("该任务未关联业务系统");
        }
        if (!Integer.valueOf(1).equals(sys.getSystemType()) && !Integer.valueOf(2).equals(sys.getSystemType())) {
            throw new RuntimeException("请先在业务系统管理中将历史系统类型修改为业务系统或配置文件");
        }
        if (sys.getAccessStatus() != 1) {
            throw new RuntimeException("业务系统未接入，无法执行测评");
        }
        resolveCatalogSnapshot(task);
        Path catalog;
        try {
            catalog = Integer.valueOf(1).equals(sys.getSystemType()) && Boolean.TRUE.equals(task.getCatalogConnected()) ? bizSystemService.findCatalog(sys) : null;
        } catch (java.io.IOException e) {
            throw new IllegalArgumentException("无法读取敏感数据清单", e);
        }
        String code = sys.getCode();
        if (code == null || code.trim().isEmpty()) {
            throw new RuntimeException("该业务系统未上传测评源码文件夹");
        }

        Path codePath;
        try {
            codePath = UploadStorageUtil.resolveAbsolutePath(code);
        } catch (IllegalArgumentException e) {
            throw new RuntimeException(e.getMessage());
        }
        if (!Files.exists(codePath) || !Files.isDirectory(codePath)) {
            throw new RuntimeException("源码文件夹不存在：" + codePath);
        }
        long phaseStarted = System.nanoTime();
        CodeLanguageUtil.LanguageProfile languageProfile = CodeLanguageUtil.detectProfile(codePath, sys.getSystemType());
        double languageDetectionSeconds = elapsedSeconds(phaseStarted);
        if (!languageProfile.hasSupportedSource()) {
            throw new RuntimeException("未识别到该系统类型支持的文件：业务系统需要 Java、Python、C/C++ 源码或 SQL 初始化文件，配置文件类型需要有效的 JSON 数据清单");
        }

        new org.springframework.transaction.support.TransactionTemplate(transactionManager).executeWithoutResult(status -> {
            if (bizSystemMapper.lockSystem(task.getSystemId()) == null) {
                throw new IllegalStateException("业务系统已删除，请刷新任务列表");
            }
            if (evalTaskMapper.startRunnableTask(taskId) != 1) {
                throw new IllegalStateException("任务状态已变更，请刷新任务列表");
            }
        });
        return new PreparedEvaluation(task, sys, codePath, catalog, languageProfile, evaluationStarted, languageDetectionSeconds);
    }

    private EvaluateResult executeEvaluation(PreparedEvaluation prepared) {
        EvalTask task = prepared.task();
        Integer taskId = task.getId();
        BizSystem sys = prepared.system();
        Path codePath = prepared.codePath();
        Path catalog = prepared.catalog();
        CodeLanguageUtil.LanguageProfile languageProfile = prepared.profile();
        long evaluationStarted = prepared.started();
        double languageDetectionSeconds = prepared.detectionSeconds();
        long phaseStarted;
        try {
            riskAlarmMapper.deleteByTaskId(taskId);
            evalReportMapper.deleteByTaskId(taskId);
            Map<String, Double> engineTimings = new LinkedHashMap<>();
            phaseStarted = System.nanoTime();
            PythonCryptoAnalysisResult pythonResult = languageProfile.hasPython()
                    ? pythonCryptoAnalysisService.analyze(codePath, taskId, catalog)
                    : PythonCryptoAnalysisResult.skipped("语言路由未选择 Python 分析器");
            if (languageProfile.hasPython() && !pythonResult.isComplete()) throw new IllegalStateException("Python 检测失败：" + pythonResult.getMessage());
            if (languageProfile.hasPython()) engineTimings.put("Python Joern/语义分析", elapsedSeconds(phaseStarted));
            phaseStarted = System.nanoTime();
            CppCryptoAnalysisResult cppResult = languageProfile.hasCpp()
                    ? cppCryptoAnalysisService.analyze(codePath, taskId, catalog)
                    : CppCryptoAnalysisResult.skipped("语言路由未选择 C/C++ Joern 分析器");
            if (languageProfile.hasCpp() && !cppResult.isComplete()) throw new IllegalStateException("C/C++ 检测失败：" + cppResult.getMessage());
            if (languageProfile.hasCpp()) engineTimings.put("C/C++ Joern/DSL分析", elapsedSeconds(phaseStarted));
            phaseStarted = System.nanoTime();
            CommercialCryptoSastResult sastResult = languageProfile.hasJava()
                    ? commercialCryptoSastService.analyze(codePath, taskId)
                    : CommercialCryptoSastResult.skipped("非 Java 项目，不执行 CrySL/SAST");
            if (languageProfile.hasJava() && sastResult.getStatus() != CommercialCryptoSastResult.Status.SKIPPED && !sastResult.isComplete()) throw new IllegalStateException("Java 检测失败（CrySL/SAST）：" + sastResult.getMessage());
            if (languageProfile.hasJava()) engineTimings.put("Java CrySL/SAST", elapsedSeconds(phaseStarted));
            phaseStarted = System.nanoTime();
            JavaSecurityFlowAnalysisResult javaFlowResult = languageProfile.hasJava()
                    ? javaSecurityFlowAnalysisService.analyze(codePath, taskId, catalog)
                    : JavaSecurityFlowAnalysisResult.skipped("非 Java 项目，不执行安全流分析");
            if (languageProfile.hasJava() && !javaFlowResult.isComplete()) throw new IllegalStateException("Java 检测失败（安全流）：" + javaFlowResult.getMessage());
            if (languageProfile.hasJava()) engineTimings.put("Java Joern安全流", elapsedSeconds(phaseStarted));
            SqlAccessAnalysis.Result sqlAccess = null;
            String sqlFailure = null;
            if (Integer.valueOf(1).equals(sys.getSystemType())) {
                phaseStarted = System.nanoTime();
                try {
                    sqlAccess = SqlAccessAnalysis.analyze(codePath);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw new IllegalStateException("数据库与后端权限分析中断", e);
                } catch (Exception e) {
                    log.warn("数据库与后端权限分析失败", e);
                    sqlFailure = "数据库与后端权限分析未完整执行：" + e.getMessage();
                }
                engineTimings.put("数据库与后端权限检查", elapsedSeconds(phaseStarted));
            }
            if (sqlFailure != null) throw new IllegalStateException(sqlFailure);
            long postProcessingStarted = System.nanoTime();

            Map<String, Object> scanSummary = new LinkedHashMap<>();
            scanSummary.put("totalFiles", languageProfile.totalFiles());
            scanSummary.put("javaFiles", languageProfile.javaFiles());
            scanSummary.put("cppFiles", languageProfile.cppFiles());
            scanSummary.put("pythonFiles", languageProfile.pythonFiles());
            scanSummary.put("configFiles", languageProfile.configFiles());
            scanSummary.put("databaseFiles", languageProfile.databaseFiles());
            scanSummary.put("ordinaryFiles", languageProfile.ordinaryFiles());
            scanSummary.put("storageNeedsReview", Integer.valueOf(3).equals(sys.getSystemType()));
            scanSummary.put("languages", languageProfile.languageText());
            scanSummary.put("javaEngineSelected", languageProfile.hasJava());
            scanSummary.put("cppEngineSelected", languageProfile.hasCpp());
            scanSummary.put("pythonEngineSelected", languageProfile.hasPython());
            scanSummary.put("sastEngineSelected", languageProfile.hasJava());
            scanSummary.put("engineRouting", routingText(languageProfile));
            scanSummary.put("legacyCryptoAnalyzerEnabled", false);
            scanSummary.put("regexAnalyzerEnabled", false);
            scanSummary.put("languageDetectionSeconds", languageDetectionSeconds);
            scanSummary.put("engineTimings", engineTimings);
            scanSummary.put("slowestEngine", slowestStage(engineTimings));
            scanSummary.putAll(pythonCryptoAnalysisService.buildSummary(pythonResult));
            scanSummary.putAll(cppCryptoAnalysisService.buildSummary(cppResult));
            scanSummary.putAll(commercialCryptoSastService.buildSummary(sastResult));
            scanSummary.putAll(javaSecurityFlowAnalysisService.buildSummary(javaFlowResult));
            int matchedRuleFiles = pythonResult.getFilesScanned() + cppResult.getFilesScanned()
                    + Math.max(sastResult.getSourceFilesMatched(), javaFlowResult.getFilesScanned());
            scanSummary.put("matchedFiles", matchedRuleFiles + (sqlAccess == null ? 0 : sqlAccess.files()));

            List<RiskAlarm> riskList = new ArrayList<>();
            if (sqlAccess != null) for (var finding : sqlAccess.findings()) riskList.add(finding.alarm(sys.getId(), taskId));
            if (languageProfile.hasPython()) {
                riskList.addAll(pythonCryptoAnalysisService.toRiskAlarms(
                        pythonResult, sys.getId(), taskId));
            }
            if (languageProfile.hasCpp()) {
                riskList.addAll(cppCryptoAnalysisService.toRiskAlarms(
                        cppResult, sys.getId(), taskId));
            }
            if (languageProfile.hasJava()) {
                riskList.addAll(commercialCryptoSastService.toRiskAlarms(
                        sastResult, sys.getId(), taskId));
                riskList.addAll(javaSecurityFlowAnalysisService.toRiskAlarms(
                        javaFlowResult, sys.getId(), taskId));
            }
            boolean needsReview = riskList.removeIf(risk -> {
                String rule = risk.getDetectionRule();
                return rule.endsWith("-UNPROVEN") || rule.contains("SD-FLOW-REVIEW") || rule.contains("SD-COVERAGE");
            });
            riskList = deduplicateRisks(riskList);
            needsReview |= riskList.stream().anyMatch(risk -> risk.getDetectionRule().contains("LIFECYCLE-GAPS"));

            StringBuilder report = new StringBuilder(routingMarkdown(languageProfile));
            if (sqlAccess != null) report.append(sqlAccess.markdown());
            report.append("\n## 访问控制与密钥生命周期扩展\n\n")
                    .append("Java、Python、C/C++ 均支持密钥对象的生成、使用、轮转、备份、恢复和销毁 API 追踪，按对象身份及可见控制流汇总阶段证据和缺失项。")
                    .append("访问控制证据来自 SQL 初始化记录、后端授权声明及源码调用路径。密钥阶段来自源码中的管理 API。线上角色、实际轮转日期、设备销毁结果需单独核验。\n");
            if (languageProfile.hasPython()) {
                appendKeyEvidence(report, "Python", pythonResult.getProtocolStats());
                report.append(pythonCryptoAnalysisService.toMarkdown(pythonResult));
            }
            if (languageProfile.hasCpp()) {
                appendKeyEvidence(report, "C/C++", cppResult.getProtocolStats());
                report.append(cppCryptoAnalysisService.toMarkdown(cppResult));
            }
            if (languageProfile.hasJava()) {
                report.append(commercialCryptoSastService.toMarkdown(sastResult));
                appendKeyEvidence(report, "Java", javaFlowResult.getProtocolStats());
                report.append(javaSecurityFlowAnalysisService.toMarkdown(javaFlowResult));
            }
            boolean sensitiveReview = false;
            if (catalog != null || Files.isRegularFile(codePath.resolve("data-catalog.json"))) {
                report.append("\n## 配置驱动的敏感数据追踪\n");
                if (languageProfile.hasPython()) sensitiveReview |= appendSensitiveReport(report, "Python", pythonResult.getSensitiveData());
                if (languageProfile.hasCpp()) sensitiveReview |= appendSensitiveReport(report, "C/C++", cppResult.getSensitiveData());
                if (languageProfile.hasJava()) sensitiveReview |= appendSensitiveReport(report, "Java", javaFlowResult.getSensitiveData());
                scanSummary.put("sensitiveDataNeedsReview", sensitiveReview);
            }
            report.append(performanceMarkdown(languageDetectionSeconds, engineTimings));
            List<String> incompleteReasons = new ArrayList<>();
            List<String> reviewReasons = new ArrayList<>();
            if (sqlFailure != null) incompleteReasons.add(sqlFailure);
            if (sqlAccess != null && !sqlAccess.gaps().isEmpty()) reviewReasons.add("权限证据存在待核验项，详见数据库与后端权限检查。");
            if (sqlAccess != null && !languageProfile.hasJava() && !languageProfile.hasCpp() && !languageProfile.hasPython()) reviewReasons.add("仅上传 SQL，后端授权执行路径未验证。");
            if (languageProfile.hasPython() && !pythonResult.isComplete()) incompleteReasons.add("Python 分析未完整执行。" + pythonResult.getMessage());
            if (languageProfile.hasCpp() && !cppResult.isComplete()) incompleteReasons.add("C/C++ 分析未完整执行。" + cppResult.getMessage());
            if (languageProfile.hasJava() && !sastResult.isComplete()) incompleteReasons.add("Java CrySL/SAST 分析未完整执行。" + sastResult.getMessage());
            if (languageProfile.hasJava() && !javaFlowResult.isComplete()) incompleteReasons.add("Java 安全流分析未完整执行。" + javaFlowResult.getMessage());
            if (Integer.valueOf(3).equals(sys.getSystemType())) incompleteReasons.add("上传内容包含尚未解析的二进制存储文件。");
            if (sastResult.isAnalysisCopyAdapted()) reviewReasons.add("Java CrySL/SAST 已完成扫描，但使用了经 API 兼容或返回类型修正的分析副本，需要核对其与原始源码的差异。");
            if (sensitiveReview) reviewReasons.add("敏感数据的来源、路径或保护证据需要人工复核，详见配置驱动的敏感数据追踪章节。");
            if (needsReview && riskList.isEmpty()) reviewReasons.add("检测发现尚未证实的候选线索，详见各引擎的原始结果。");
            scanSummary.put("incompleteReasons", incompleteReasons);
            scanSummary.put("reviewReasons", reviewReasons);
            String conclusion = !incompleteReasons.isEmpty() ? "部分完成"
                    : !reviewReasons.isEmpty() ? "需复核"
                    : riskList.isEmpty() ? "合规" : "存在风险";
            List<String> notes = new ArrayList<>(incompleteReasons);
            notes.addAll(reviewReasons);
            String completionReport = "# 测评执行说明\n\n" + (notes.isEmpty()
                    ? "- 所有已选择的检测阶段均已完成。\n"
                    : notes.stream().map(note -> "- " + note.replace('\n', ' ').replace('\r', ' ')).collect(java.util.stream.Collectors.joining("\n"))) + "\n\n";
            String reportContent = completionReport + report;

            EvalReportRecord reportRecord = new EvalReportRecord();
            reportRecord.setTaskId(taskId);
            reportRecord.setReportContent(reportContent);
            reportRecord.setConclusion(conclusion);
            reportRecord.setRiskCount(riskList.size());
            double postProcessingSeconds = elapsedSeconds(postProcessingStarted);
            scanSummary.put("postProcessingSeconds", postProcessingSeconds);
            long persistenceStarted = System.nanoTime();
            List<RiskAlarm> completedRisks = riskList;
            new org.springframework.transaction.support.TransactionTemplate(transactionManager).executeWithoutResult(status -> {
                evalReportMapper.incrementReportSequence();
                reportRecord.setReportNumber(evalReportMapper.currentReportSequence());
                evalReportMapper.insert(reportRecord);
                if (!completedRisks.isEmpty()) riskAlarmMapper.batchInsertRisk(completedRisks);
                task.setTaskStatus(2);
                task.setFinishTime(new Date());
                evalTaskMapper.updateTaskStatus(task);
            });
            double persistenceSeconds = elapsedSeconds(persistenceStarted);
            double totalEvaluationSeconds = elapsedSeconds(evaluationStarted);
            scanSummary.put("databasePersistenceSeconds", persistenceSeconds);
            scanSummary.put("totalEvaluationSeconds", totalEvaluationSeconds);
            Map<String, Double> allStageTimings = new LinkedHashMap<>(engineTimings);
            allStageTimings.put("语言识别", languageDetectionSeconds);
            allStageTimings.put("结果整理", postProcessingSeconds);
            allStageTimings.put("结果入库", persistenceSeconds);
            scanSummary.put("slowestStage", slowestStage(allStageTimings));
            log.info("任务{}测评执行完毕，Python状态：{}，C/C++状态：{}，SAST状态：{}，Java安全流状态：{}，总耗时：{}秒，阶段耗时：{}，报告已入库",
                    taskId,
                    pythonResult.getStatus(), cppResult.getStatus(), sastResult.getStatus(),
                    javaFlowResult.getStatus(), totalEvaluationSeconds, allStageTimings);
            return new EvaluateResult(riskList, scanSummary);
        } catch (RuntimeException e) {
            task.setFailureMessage(e.getMessage());
            markTaskFailed(task);
            throw e;
        } catch (Exception e) {
            task.setFailureMessage("测评执行失败：" + e.getMessage());
            markTaskFailed(task);
            log.error("任务{}测评异常", taskId, e);
            throw new RuntimeException("测评执行失败：" + e.getMessage(), e);
        }
    }

    private static String routingText(CodeLanguageUtil.LanguageProfile profile) {
        List<String> engines = new ArrayList<>();
        if (profile.databaseFiles() > 0 || profile.hasJava() || profile.hasPython() || profile.hasCpp()) engines.add("数据库与后端权限检查");
        if (profile.hasJava()) engines.add("Java CrySL/SAST + Joern安全流（import白名单过滤）");
        if (profile.hasCpp()) engines.add("C/C++ Joern CPG DSL（include白名单过滤）");
        if (profile.hasPython()) engines.add("Python Joern CPG协议分析（import白名单过滤）");
        return String.join("；", engines);
    }

    private static String routingMarkdown(CodeLanguageUtil.LanguageProfile profile) {
        return "# 测评引擎路由\n\n"
                + "- **识别语言**：" + profile.languageText() + "\n"
                + "- **实际执行**：" + routingText(profile) + "\n"
                + "- **路由原则**：按源码语言和 import/include 选择密码 API 规则与安全流分析。\n\n---\n\n";
    }

    private static String performanceMarkdown(double languageDetectionSeconds,
                                              Map<String, Double> engineTimings) {
        StringBuilder out = new StringBuilder("\n\n---\n\n# 性能诊断\n\n");
        out.append("- **语言识别**：").append(languageDetectionSeconds).append(" 秒\n");
        engineTimings.forEach((name, seconds) -> out.append("- **").append(name).append("**：")
                .append(seconds).append(" 秒\n"));
        out.append("- **当前最慢检测引擎**：").append(slowestStage(engineTimings)).append("\n");
        out.append("\n详细的 Joern 构图、CPG 查询、协议语义和安全流耗时见各分析器章节。\n");
        return out.toString();
    }

    private static String slowestStage(Map<String, Double> timings) {
        return timings.entrySet().stream()
                .max(Map.Entry.comparingByValue())
                .map(entry -> entry.getKey() + "（" + entry.getValue() + " 秒）")
                .orElse("无可用耗时数据");
    }

    private static void appendKeyEvidence(StringBuilder report, String language, Map<String, Object> stats) {
        if (stats == null) return;
        Map<?, ?> flow = stats.get("securityFlow") instanceof Map<?, ?> nested ? nested : stats;
        if (!(flow.get("keyLifecycleEvidence") instanceof List<?> rows) || rows.isEmpty()) return;
        Map<String, String> labels = Map.ofEntries(
                Map.entry("START", "起始"), Map.entry("ACTIVE", "有效状态"),
                Map.entry("GENERATE_REQUESTED", "生成请求"), Map.entry("IMPORT_REQUESTED", "导入请求"),
                Map.entry("USE", "使用"), Map.entry("ROTATE_REQUESTED", "轮转请求"),
                Map.entry("ROTATION_CONFIGURED", "自动轮转配置"), Map.entry("ROTATION_DISABLED", "关闭自动轮转"),
                Map.entry("BACKUP_REQUESTED", "备份请求"), Map.entry("BACKUP_EXPORTED", "备份材料已导出"),
                Map.entry("BACKUP_BOUND", "密钥已放入存储容器"), Map.entry("BACKUP_PERSISTED", "备份写出请求"),
                Map.entry("RESTORE_REQUESTED", "恢复请求"), Map.entry("RECOVER_REQUESTED", "恢复已删除密钥"),
                Map.entry("DISABLED", "停用"), Map.entry("ENABLED", "启用"), Map.entry("MATERIAL_ABSENT", "密钥材料已删除"),
                Map.entry("PENDING_DELETION", "已安排删除"), Map.entry("CANCEL_DELETION", "取消删除"),
                Map.entry("SOFT_DELETED", "软删除请求"), Map.entry("PURGE_REQUESTED", "永久清除请求"),
                Map.entry("DESTROY_REQUESTED", "已请求销毁"), Map.entry("RELEASED", "内存对象释放"),
                Map.entry("CLEAR_REQUESTED", "内存清零请求"));
        Map<String, String> stages = Map.of("GENERATE", "生成或导入", "USE", "使用", "ROTATE", "轮转或轮转配置",
                "BACKUP", "备份", "RESTORE", "恢复", "DESTROY", "销毁或删除安排");
        report.append("\n### ").append(language).append(" 密钥生命周期 API 证据\n")
                .append("按同一密钥的可见路径检查生成、使用、轮转、备份、恢复和销毁。支持部分返回密钥与操作包装函数。")
                .append("缺少阶段表示本次源码未证明其管理措施，需结合密钥用途与外部策略复核。API成功结果、备份可用性与最终销毁需核对审计证据。\n");
        Set<String> responsibilities = new LinkedHashSet<>();
        for (Object item : rows) {
            if (!(item instanceof Map<?, ?> row)) continue;
            report.append("- ").append(row.get("file")).append(":").append(row.get("line"))
                    .append(" · ").append(row.get("api")).append(" · ");
            List<String> outcomes = new ArrayList<>();
            if (row.get("exitStates") instanceof List<?> states) {
                for (Object state : states) outcomes.add(labels.getOrDefault(state, String.valueOf(state)));
            }
            report.append(outcomes.isEmpty() ? "已观察到调用，密钥标识或出口未解析" : String.join(" / ", outcomes))
                    .append("\n");
            if (row.get("events") instanceof List<?> events) {
                for (Object value : events) {
                    if (!(value instanceof Map<?, ?> event)) continue;
                    report.append("  - ").append(event.get("file")).append(":").append(event.get("line"))
                            .append(" ").append(event.get("api")).append(" ")
                            .append(labels.getOrDefault(event.get("state"), String.valueOf(event.get("state")))).append("\n");
                }
            }
            if (row.get("missingStages") instanceof List<?> missing && !missing.isEmpty()) {
                List<String> names = new ArrayList<>();
                for (Object stage : missing) names.add(stages.getOrDefault(stage, String.valueOf(stage)));
                report.append("  - 缺少的阶段证据 ").append(String.join("、", names)).append("\n");
            }
            String assessment = String.valueOf(row.get("assessment"));
            report.append("  - 检测结论 ").append(switch (assessment) {
                case "SOURCE_EVENTS_COMPLETE" -> "当前规则要求的源码API阶段已覆盖，执行结果与外部措施待核验";
                case "SOURCE_EVIDENCE_INCOMPLETE" -> "密钥生命周期证据不完整，需复核缺少的阶段";
                case "INVALID_USE_PATH" -> "存在停用或销毁请求后继续使用的路径";
                case "INVALID_TRANSITION" -> "存在不满足前置状态的生命周期操作";
                default -> "外部密钥或关联范围尚需复核";
            }).append("\n");
            if (row.get("externalResponsibilities") instanceof List<?> notes) {
                for (Object note : notes) responsibilities.add(String.valueOf(note));
            }
        }
        for (String responsibility : responsibilities) report.append("- 核验事项 ").append(responsibility).append("\n");
    }

    private static double elapsedSeconds(long startedNanos) {
        return Math.round((System.nanoTime() - startedNanos) / 1_000_000.0) / 1000.0;
    }

    private static List<RiskAlarm> deduplicateRisks(List<RiskAlarm> risks) {
        List<RiskAlarm> result = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        for (RiskAlarm risk : risks) {
            String key = risk.getRiskType() + "|" + risk.getRiskLevel() + "|" + risk.getRiskDesc();
            if (seen.add(key)) {
                result.add(risk);
            }
        }
        return result;
    }

    private void markTaskFailed(EvalTask task) {
        if (task.getFailureMessage() != null && task.getFailureMessage().length() > 1000) task.setFailureMessage(task.getFailureMessage().substring(0, 1000));
        task.setTaskStatus(3);
        task.setFinishTime(new Date());
        evalTaskMapper.updateTaskStatus(task);
    }

    private static boolean appendSensitiveReport(StringBuilder report, String language, com.fasterxml.jackson.databind.JsonNode result) {
        report.append("\n### ").append(language).append("\n");
        if (result == null || !"ANALYZED".equals(result.path("status").asText())) {
            report.append("清单分析未完成。").append(result == null ? "缺少分析结果" : result.path("message").asText()).append("\n");
            return true;
        }
        for (var entry : result.path("inventory")) {
            report.append("- ").append(entry.path("kind").asText()).append(" / ").append(entry.path("name").asText())
                    .append("，来源节点数 ").append(entry.path("sourceCount").asInt()).append("\n");
        }
        for (var trace : result.path("traces")) {
            report.append("\n").append(trace.path("name").asText()).append(" → ").append(trace.path("sink").asText()).append("\n");
            for (var step : trace.path("path")) {
                report.append("- ").append(step.path("file").asText()).append(":").append(step.path("line").asInt())
                        .append(" · 节点 ").append(step.path("id").asText()).append("\n");
            }
            trace.path("evidence").fields().forEachRemaining(field -> {
                report.append("- ").append(field.getKey()).append("：");
                if (field.getValue().isEmpty()) report.append("未观察到关联证据");
                else field.getValue().forEach(e -> report.append(e.asText()).append(" "));
                report.append("\n");
            });
        }
        if (result.path("traces").isEmpty()) report.append("未建立到支持的使用点的路径，结果待核验。\n");
        return true; // Static path evidence does not certify runtime enforcement.
    }

    private boolean hasUploadedSource(BizSystem system) {
        if (system == null || !Integer.valueOf(1).equals(system.getSystemType())
                || !Integer.valueOf(1).equals(system.getAccessStatus())
                || system.getCode() == null || system.getCode().isBlank()) {
            return false;
        }
        try {
            Path root = UploadStorageUtil.resolveAbsolutePath(system.getCode());
            return CodeLanguageUtil.detectProfile(root, 1).hasSupportedSource();
        } catch (IllegalArgumentException | SecurityException e) {
            return false;
        }
    }

    public List<BizSystem> getAccessSystemList() {
        return bizSystemMapper.selectAllSystem().stream()
                .filter(this::hasUploadedSource)
                .toList();
    }
}
