package com.cryptoanalyzer.scanner;

import com.cryptoanalyzer.config.ScannerConfig;
import com.cryptoanalyzer.model.FileScanResult;
import com.cryptoanalyzer.model.ProjectScanResult;
import com.cryptoanalyzer.model.ScanContext;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * 项目扫描器核心入口类，负责统筹整个业务系统项目的递归扫描流程
 * <p>
 * 核心职责：
 * 1. 接收项目根目录路径，完成路径合法性校验
 * 2. 初始化扫描上下文（ScanContext），协调 DirectoryScanner 执行目录递归扫描
 * 3. 汇总所有文件的扫描结果（FileScanResult），构建项目级扫描结果（ProjectScanResult）
 * 4. 输出扫描过程的日志摘要，供监控和调试使用
 * </p>
 * 设计定位：Scanner 层的顶层调度类，不直接处理文件内容解析，仅负责流程编排和结果汇总
 * 具体文件级扫描逻辑由 DirectoryScanner、JavaFileScanner 等底层组件实现。
 *
 * <h3>典型用法</h3>
 * <pre>{@code
 * ScannerConfig config = ScannerConfig.builder()
 *         .addExcludedDirectory("frontend")  // 排除前端目录
 *         .build();
 *
 * ProjectScanner scanner = new ProjectScanner(config);
 * ProjectScanResult result = scanner.scan(Paths.get("D:/projects/ruoyi-vue-pro"));
 *
 * System.out.println("扫描文件数: " + result.getTotalFileCount());
 * System.out.println("命中文件数: " + result.getMatchedFileCount());
 * System.out.println("总匹配数:   " + result.getTotalMatchCount());
 * }</pre>
 *
 * <h3>架构层级关系</h3>
 * <pre>
 *   [ProjectScanner]  ──►  [DirectoryScanner]  ──►  [JavaFileScanner]
 *         │                                                    │
 *         └──────────────►  ProjectScanResult  ◄───────────────┘
 *                                    │
 *                                    ▼
 *                            [Analyzer 层]  (后续实现：结果分析)
 *                                    │
 *                                    ▼
 *                            [Rules 层]     (插件化，每个算法一个 Rule)
 *                                    │
 *                                    ▼
 *                            [Report 层]    (扫描报告输出)
 * </pre>
 *
 * @author guojy
 * @version 1.0
 */
public class ProjectScanner {

    // 1.成员变量

    /**
     * 日志组件，用于输出扫描过程中的关键信息（开始/结束、统计数据、异常提示等）
     * 日志命名空间绑定到当前类，便于日志分类筛选
     */
    private static final Logger log = LoggerFactory.getLogger(ProjectScanner.class);

    /**
     * 扫描器配置项，包含排除目录、文件类型过滤、扫描规则等核心配置
     * 初始化后不可修改，保证扫描过程中配置的一致性
     */
    private final ScannerConfig config;

    // 2.构造方法

    /**
     * 无参构造器：使用默认配置创建项目扫描器
     * 默认配置规则：
     * - 不排除任何目录
     * - 仅扫描 .java 后缀文件
     * - 启用默认的加密算法匹配规则
     */
    public ProjectScanner() {
        // 构建默认配置的 ScannerConfig 实例
        this(ScannerConfig.builder().build());
    }

    /**
     * 有参构造器：使用自定义配置创建项目扫描器
     *
     * @param config 扫描器配置对象，包含排除目录、文件过滤规则等核心参数
     * @throws NullPointerException 如果 config 为 null 则抛出空指针异常
     */
    public ProjectScanner(ScannerConfig config) {
        // 校验配置非空，保证后续扫描流程有合法配置支撑
        this.config = Objects.requireNonNull(config, "ScannerConfig 不能为 null");
    }

    // 3.成员方法

    /**
     * 核心扫描方法：扫描指定的项目根目录，返回项目级扫描结果
     * 执行流程：
     * 1. 校验入参路径合法性（非空、存在、是目录、可读）
     * 2. 标准化路径（绝对路径 + 规范化，避免路径歧义）
     * 3. 初始化扫描上下文，协调目录扫描器执行递归扫描
     * 4. 汇总扫描结果，构建项目级扫描结果对象
     * 5. 输出扫描摘要日志
     *
     * @param projectRoot 项目根目录的 Path 对象（支持绝对/相对路径）
     * @return 项目级扫描汇总结果，包含文件扫描列表、统计数据、耗时等
     * @throws NullPointerException     如果 projectRoot 为 null 则抛出空指针异常
     * @throws IllegalArgumentException 如果路径不存在/非目录/不可读则抛出参数非法异常
     */
    public ProjectScanResult scan(Path projectRoot) {
        // 第一步：校验入参非空，避免空路径导致后续流程异常
        Objects.requireNonNull(projectRoot, "项目根目录不能为 null");

        // 第二步：标准化路径，消除路径格式歧义（如 ../ 等相对路径符号）
        Path normalizedRoot = projectRoot.toAbsolutePath().normalize();

        // 第三步：校验路径合法性，提前拦截无效路径
        validateProjectRoot(normalizedRoot);

        // 记录扫描开始日志，便于追踪扫描任务启动时间
        log.info("开始扫描项目: {}", normalizedRoot);
        Instant startTime = Instant.now(); // 记录扫描开始时间，用于计算耗时

        // 第四步：初始化扫描上下文对象，传递根路径和配置
        ScanContext context = new ScanContext(normalizedRoot, config);
        // 创建目录扫描器对象，负责递归遍历目录并处理文件
        DirectoryScanner directoryScanner = new DirectoryScanner(context);

        // 第五步：执行核心扫描逻辑，获取所有文件的扫描结果
        List<FileScanResult> fileResults = directoryScanner.scan(normalizedRoot);

        // 记录扫描结束时间，计算总耗时
        Instant endTime = Instant.now();

        // 第六步：汇总扫描结果，构建项目级结果对象
        ProjectScanResult result = buildResult(normalizedRoot, startTime, endTime,
                fileResults, context);

        // 第七步：输出扫描摘要日志，便于快速了解扫描结果
        logScanSummary(result);

        // 返回最终的项目扫描结果，供上层 Analyzer 层消费
        return result;
    }

    /**
     * 重载扫描方法：支持字符串格式的项目根路径，简化调用方使用
     * 内部转换为 Path 对象后调用核心 scan(Path) 方法
     *
     * @param projectRootPath 项目根目录的路径字符串（如 "D:/projects/ruoyi-vue-pro"）
     * @return 项目级扫描汇总结果
     * @throws NullPointerException     如果 projectRootPath 为 null 则抛出空指针异常
     * @throws IllegalArgumentException 如果路径不存在/非目录/不可读则抛出参数非法异常
     * @throws java.nio.file.InvalidPathException 如果路径字符串格式非法则抛出路径无效异常
     */
    public ProjectScanResult scan(String projectRootPath) {
        // 将字符串路径转换为 Path 对象，复用核心扫描逻辑
        return scan(Path.of(projectRootPath));
    }

    /**
     * 获取当前扫描器使用的配置对象（只读）
     * 供上层调用方查看当前扫描配置，便于调试和配置校验
     *
     * @return 不可修改的 ScannerConfig 配置对象
     */
    public ScannerConfig getConfig() {
        return config;
    }

    /**
     * 私有辅助方法：校验项目根目录的合法性
     * 校验维度：路径存在性、是否为目录、是否可读
     * 提前拦截无效路径，避免后续扫描流程出现运行时异常
     *
     * @param projectRoot 标准化后的项目根目录路径
     * @throws IllegalArgumentException 路径不存在/非目录/不可读时抛出参数非法异常
     */
    private void validateProjectRoot(Path projectRoot) {
        // 校验1：路径是否存在
        if (!Files.exists(projectRoot)) {
            throw new IllegalArgumentException("项目目录不存在: " + projectRoot);
        }
        // 校验2：路径是否为目录（而非文件）
        if (!Files.isDirectory(projectRoot)) {
            throw new IllegalArgumentException("路径不是目录: " + projectRoot);
        }
        // 校验3：目录是否可读（权限校验）
        if (!Files.isReadable(projectRoot)) {
            throw new IllegalArgumentException("项目目录不可读: " + projectRoot);
        }
    }

    /**
     * 私有辅助方法：构建项目级扫描结果对象
     * 汇总扫描过程中的核心数据：根路径、耗时、文件结果列表、各类统计数
     *
     * @param projectRoot   标准化后的项目根目录路径
     * @param startTime     扫描开始时间戳
     * @param endTime       扫描结束时间戳
     * @param fileResults   所有文件的扫描结果列表
     * @param context       扫描上下文，包含跳过/出错的统计数据
     * @return 完整的 ProjectScanResult 项目扫描结果对象
     */
    private ProjectScanResult buildResult(Path projectRoot, Instant startTime,
                                          Instant endTime, List<FileScanResult> fileResults,
                                          ScanContext context) {
        // 构建并返回项目扫描结果，包含以下核心数据：
        // 1. 项目根路径 2. 扫描起止时间 3. 文件扫描结果列表 4. 各类跳过/出错统计
        return new ProjectScanResult(
                projectRoot,
                startTime,
                endTime,
                new ArrayList<>(fileResults), // 拷贝列表，避免外部修改
                context.getSkippedDirectoryCount(), // 跳过的目录数（如排除目录）
                context.getSkippedFileCount(),      // 跳过的文件数（如非Java文件）
                context.getErrorFileCount()         // 扫描出错的文件数（如文件读取失败）
        );
    }

    /**
     * 私有辅助方法：输出扫描摘要日志
     * 打印核心统计数据，便于快速了解扫描结果，支持问题排查和进度监控
     *
     * @param result 项目级扫描结果对象
     */
    private void logScanSummary(ProjectScanResult result) {
        // 基础扫描结果日志
        log.info("扫描完成: {}", result);
        log.info("  - 扫描文件总数: {}", result.getTotalFileCount()); // 扫描的文件总数
        log.info("  - 命中文件数:   {}", result.getMatchedFileCount()); // 包含匹配项的文件数
        log.info("  - 总匹配条目:   {}", result.getTotalMatchCount()); // 所有文件的匹配项总数
        log.info("  - 跳过目录数:   {}", result.getSkippedDirectoryCount()); // 跳过的目录数
        log.info("  - 跳过文件数:   {}", result.getSkippedFileCount()); // 跳过的文件数
        log.info("  - 出错文件数:   {}", result.getErrorFileCount()); // 扫描出错的文件数
        log.info("  - 耗时:         {}", result.getScanDuration()); // 扫描总耗时

        // 按类别输出匹配统计（如对称加密、非对称加密等）
        if (!result.getMatchCountByCategory().isEmpty()) {
            log.info("  - 按类别统计:");
            result.getMatchCountByCategory().forEach((category, count) ->
                    log.info("      {} : {}", category.getDisplayName(), count));
        }
    }
}