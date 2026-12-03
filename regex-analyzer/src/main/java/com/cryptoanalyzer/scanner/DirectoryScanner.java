package com.cryptoanalyzer.scanner;

import com.cryptoanalyzer.config.ScannerConfig;
import com.cryptoanalyzer.model.CodeMatch;
import com.cryptoanalyzer.model.FileScanResult;
import com.cryptoanalyzer.model.MatchCategory;
import com.cryptoanalyzer.model.ScanContext;
import com.cryptoanalyzer.util.FileUtils;
import com.cryptoanalyzer.util.KeywordMatcher;
import com.cryptoanalyzer.util.SourceFileType;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Stream;

/**
 * 目录扫描器核心类
 * <p>
 * 核心职责：
 * 1. 递归遍历指定根目录的所有子目录/文件，按配置过滤无需扫描的目录/文件类型
 * 2. 对不同类型文件分发到对应扫描逻辑：
 *    - .java 文件 → 交给 JavaFileScanner 处理
 *    - 配置文件（xml/yml/yaml/properties）→ 内置关键字匹配逻辑扫描
 *    - 其他文件 → 跳过
 * 3. 统计扫描过程中的关键指标（扫描文件数、跳过文件数、错误文件数等）
 * </p>
 * <p>
 * 设计约束：
 * - 仅被 ProjectScanner 调用，不对外暴露
 * - 自动跳过 target/.git/node_modules 等通用无关目录（由 ScannerConfig 配置）
 * - 扫描过程中捕获 IO 异常，保证递归遍历不中断
 * </p>
 *
 * @author （可补充作者）
 * @version 1.0
 */
public class DirectoryScanner {

    // 1.成员变量

    // 日志组件（SLF4J 门面，适配 logback/log4j 等实现，用于打印不同级别日志，替代sout）
    private static final Logger log = LoggerFactory.getLogger(DirectoryScanner.class);

    // 扫描上下文：贯穿整个扫描流程，存储配置、统计数据、全局状态等
    private final ScanContext context;

    // Java 文件专属扫描器：封装 .java 文件的关键字/敏感信息匹配逻辑
    private final JavaFileScanner javaFileScanner;

    // C/C++ 文件扫描器
    private final CppFileScanner cppFileScanner;

    // Python 文件扫描器
    private final PythonFileScanner pythonFileScanner;

    // 2.构造方法

    /**
     * 构造器：初始化目录扫描器，绑定扫描上下文并创建 Java 文件扫描器实例
     *
     * @param context 扫描上下文（包含扫描配置、统计计数器等核心数据）
     * @throws NullPointerException 若 context 为 null 时抛出（若 JavaFileScanner 构造器有校验则会触发）
     */
    public DirectoryScanner(ScanContext context) {
        this.context = context;
        this.javaFileScanner = new JavaFileScanner(context);
        this.cppFileScanner = new CppFileScanner(context);
        this.pythonFileScanner = new PythonFileScanner(context);
    }

    // 3.成员方法

    /**
     * 对外核心入口：递归扫描指定目录，返回所有符合条件文件的扫描结果
     *
     * @param directory 待扫描的根目录路径（必须是目录，否则直接返回空列表）
     * @return 目录下所有被扫描文件的结果列表（FileScanResult 包含文件路径、匹配结果、文件大小等）
     */
    public List<FileScanResult> scan(Path directory) {
        // 初始化当前目录的扫描结果集
        List<FileScanResult> results = new ArrayList<>();

        // 前置校验：若传入路径不是目录，打印警告并返回空结果
        if (!Files.isDirectory(directory)) {
            log.warn("扫描路径非目录，跳过处理: {}", directory);
            return results;
        }

        // 扫描 directory 路径下的所有直接子项（一层），遇到子目录则递归进入
        // 遇到普通文件则调用 scanFile 进行具体分析
        // 其他类型（如符号链接、设备文件等）直接跳过。所有非空结果最终存入 results 集合
        try (Stream<Path> entries = Files.list(directory)) {
            // 文件系统的目录遍历顺序通常是不确定的,排序后遍历（保证扫描顺序稳定，便于日志追踪和结果对比）
            List<Path> sortedEntries = entries.sorted().toList();

            // 逐个处理目录的子项
            // import java.nio.file.Files;
            // import java.nio.file.Path;
            for (Path entry : sortedEntries) {
                if (Files.isDirectory(entry)) {
                    // 处理子目录：递归扫描（先判断是否排除，再递归）
                    results.addAll(scanDirectory(entry));
                } else if (Files.isRegularFile(entry)) {
                    // 处理普通文件：路由到对应扫描逻辑
                    FileScanResult fileResult = scanFile(entry);
                    if (fileResult != null) {
                        results.add(fileResult);
                    }
                }
                // 非文件/非目录（如符号链接）：直接跳过，无处理
            }
        } catch (IOException e) {
            // 捕获目录遍历异常（如权限不足、目录被删除），打印错误日志（含堆栈），保证扫描不中断
            log.error("遍历目录失败，目录路径: {}", directory, e);
        }

        // 返回当前目录下所有文件的扫描结果（包含子目录递归结果）
        return results;
    }

    /**
     * scan内部辅助方法：处理单个子目录
     * 核心逻辑：判断目录是否被排除 → 若未排除则递归扫描；若排除则统计跳过数并返回空列表
     *
     * @param dir 待判断/扫描的子目录路径
     * @return 子目录的扫描结果列表（排除则为空）
     */
    private List<FileScanResult> scanDirectory(Path dir) {
        // 获取目录名（如 "target"、"src"）
        String dirName = dir.getFileName().toString();
        // 获取扫描配置（包含排除目录列表、包含文件扩展名等规则）
        ScannerConfig config = context.getConfig();

        // 校验：若目录在排除列表中，记录日志+统计跳过数，返回空
        if (config.isDirectoryExcluded(dirName)) {
            log.debug("命中目录排除规则，跳过目录: {}", dir);
            context.incrementSkippedDirectory(); // 上下文计数器+1（统计跳过的目录数）
            return List.of(); // 返回不可变空列表，避免 NPE
        }

        // 未排除则递归扫描该子目录
        return scan(dir);
    }

    /**
     * scan内部辅助方法：处理单个文件，按扩展名路由到对应扫描逻辑
     *
     * @param filePath 待扫描的文件路径（必须是普通文件）
     * @return 该文件的扫描结果（FileScanResult）；若文件类型不匹配/被跳过则返回 null
     */
    private FileScanResult scanFile(Path filePath) {
        ScannerConfig config = context.getConfig();
        // 获取文件扩展名（如 "java"、"yml"，取决于 FileUtils 实现）
        String extension = FileUtils.getExtension(filePath);

        // 规则1：文件扩展名不在扫描范围内 → 统计跳过数，返回 null
        if (!config.isExtensionIncluded(extension)) {
            context.incrementSkippedFile();
            return null;
        }

        // 规则2：是配置文件但配置中关闭了配置文件扫描 → 统计跳过数，返回 null
        if (isConfigFile(extension) && !config.isScanConfigFiles()) {
            context.incrementSkippedFile();
            return null;
        }

        // 日志追踪：开始扫描该文件（debug 级别，生产环境可关闭，不影响性能）
        log.debug("开始扫描文件: {}", filePath);

        // 路由逻辑：按扩展名分发到对应扫描器
        if (SourceFileType.isJava(extension)) {
            return javaFileScanner.scan(filePath);
        }

        if (SourceFileType.isCpp(extension)) {
            return cppFileScanner.scan(filePath);
        }

        if (SourceFileType.isPython(extension)) {
            return pythonFileScanner.scan(filePath);
        }

        if (isConfigFile(extension)) {
            // 配置文件 → 交给内置配置文件扫描逻辑
            return scanConfigFile(filePath, extension);
        }

        // 兜底：未匹配到任何扫描逻辑 → 统计跳过数，返回 null
        context.incrementSkippedFile();
        return null;
    }

    /**
     * scanFile内部辅助方法：扫描配置文件（xml/yml/yaml/properties）
     * 核心逻辑：读取文件内容 → 逐行匹配敏感关键字（如 datasource.password）→ 去重匹配结果 → 返回扫描结果
     *
     * @param filePath  配置文件路径
     * @param extension 文件扩展名（用于封装结果）
     * @return 配置文件的扫描结果（包含匹配到的敏感信息、文件大小等）
     */
    private FileScanResult scanConfigFile(Path filePath, String extension) {
        ScannerConfig config = context.getConfig();
        // 获取文件大小（用于结果封装，也可用于大文件过滤,FileUtils实现）
        long fileSize = FileUtils.getFileSize(filePath);

        // 规则：文件大小超过配置的最大值 → 跳过扫描，返回空匹配结果
        if (fileSize > config.getMaxFileSizeBytes()) {
            context.incrementSkippedFile();
            return new FileScanResult(filePath, extension, List.of(), fileSize);
        }

        try {
            // 读取文件所有行（按行处理，避免大文件占用过多内存）
            List<String> lines = FileUtils.readAllLines(filePath);
            // 存储当前文件的所有敏感信息匹配结果
            List<CodeMatch> matches = new ArrayList<>();

            // 逐行扫描：i 是索引（从0开始），lineNum 是行号（从1开始，符合用户阅读习惯）
            for (int i = 0; i < lines.size(); i++) {
                String line = lines.get(i);
                int lineNum = i + 1;

                // 1. 匹配配置文件专属的关键字（如 jasypt.encryptor.password）
                matches.addAll(KeywordMatcher.matchConfigKey(line, lineNum, config));

                // 2. 匹配通用密码关键字（如 password、secret、key 等）
                if (KeywordMatcher.containsPasswordKeyword(line, config)) {
                    matches.addAll(KeywordMatcher.matchLine(
                            line, lineNum, config, MatchCategory.CONFIG_ENTRY));
                }
            }

            // 去重：避免同一行同一关键字被多次匹配（LinkedHashSet 保证顺序+去重）
            matches = deduplicateMatches(matches);
            // 统计：扫描完成的文件数+1
            context.incrementScannedFile();
            // 返回配置文件扫描结果
            return new FileScanResult(filePath, extension, matches, fileSize);

        } catch (IOException e) {
            // 捕获文件读取异常（如权限不足、文件被删除、编码错误）
            log.error("读取配置文件失败，文件路径: {}", filePath, e);
            // 统计：错误文件数+1
            context.incrementErrorFile();
            // 返回包含异常信息的扫描结果（标记为错误）
            return new FileScanResult(filePath, extension, List.of(), fileSize,
                    true, e.getMessage());
        }
    }

    /**
     * 内部工具方法：判断文件是否为配置文件（基于扩展名）
     *
     * @param extension 文件扩展名（大小写不敏感）
     * @return true = 是配置文件；false = 非配置文件
     */
    private boolean isConfigFile(String extension) {
        return "xml".equalsIgnoreCase(extension)
                || "yml".equalsIgnoreCase(extension)
                || "yaml".equalsIgnoreCase(extension)
                || java.util.Set.of("properties", "json", "ini", "conf", "cnf", "toml", "sql", "txt", "csv", "tsv", "log").contains(extension.toLowerCase());
    }

    /**
     * 内部工具方法：对匹配结果去重（保留顺序）
     * 原理：LinkedHashSet 基于哈希表 + 链表，既去重又保留插入顺序
     *
     * @param matches 可能包含重复项的匹配结果列表
     * @return 去重后的匹配结果列表
     */
    private List<CodeMatch> deduplicateMatches(List<CodeMatch> matches) {
        Set<CodeMatch> uniqueMatches = new LinkedHashSet<>(matches);
        return new ArrayList<>(uniqueMatches);
    }
}
