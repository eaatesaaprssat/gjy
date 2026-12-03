package com.cryptoanalyzer.model;

import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 整个业务系统项目的扫描汇总结果(整体结果)
 * <p>
 * ProjectScanner 的最终输出，包含所有文件的扫描结果及统计信息，
 * 将作为 Analyzer 层的输入。
 * </p>
 */
public class ProjectScanResult {

    /** 被扫描的项目根目录 */
    private final Path projectRoot;

    /** 扫描开始时间 */
    private final Instant scanStartTime;

    /** 扫描结束时间 */
    private final Instant scanEndTime;

    /** 所有文件的扫描结果 */
    private final List<FileScanResult> fileResults;

    /** 扫描过程中跳过的目录数量 */
    private final int skippedDirectoryCount;

    /** 扫描过程中跳过的文件数量 */
    private final int skippedFileCount;

    /** 扫描过程中出错的文件数量 */
    private final int errorFileCount;

    public ProjectScanResult(Path projectRoot, Instant scanStartTime, Instant scanEndTime,
                             List<FileScanResult> fileResults,
                             int skippedDirectoryCount, int skippedFileCount,
                             int errorFileCount) {
        this.projectRoot = projectRoot;
        this.scanStartTime = scanStartTime;
        this.scanEndTime = scanEndTime;
        this.fileResults = new ArrayList<>(fileResults);
        this.skippedDirectoryCount = skippedDirectoryCount;
        this.skippedFileCount = skippedFileCount;
        this.errorFileCount = errorFileCount;
    }

    public Path getProjectRoot() {
        return projectRoot;
    }

    public Instant getScanStartTime() {
        return scanStartTime;
    }

    public Instant getScanEndTime() {
        return scanEndTime;
    }

    public Duration getScanDuration() {
        return Duration.between(scanStartTime, scanEndTime);
    }

    public List<FileScanResult> getFileResults() {
        return Collections.unmodifiableList(fileResults);
    }

    /** 仅返回包含匹配项的文件结果 */
    public List<FileScanResult> getMatchedFileResults() {
        return fileResults.stream()
                .filter(FileScanResult::hasMatches)
                .toList();
    }

    public int getTotalFileCount() {
        return fileResults.size();
    }

    public int getMatchedFileCount() {
        return (int) fileResults.stream().filter(FileScanResult::hasMatches).count();
    }

    public int getTotalMatchCount() {
        return fileResults.stream().mapToInt(FileScanResult::getMatchCount).sum();
    }

    public int getSkippedDirectoryCount() {
        return skippedDirectoryCount;
    }

    public int getSkippedFileCount() {
        return skippedFileCount;
    }

    public int getErrorFileCount() {
        return errorFileCount;
    }

    /**
     * 按匹配类别统计命中数量。
     *
     * @return 类别 -> 数量 的有序映射
     */
    public Map<MatchCategory, Integer> getMatchCountByCategory() {
        Map<MatchCategory, Integer> stats = new LinkedHashMap<>();
        for (MatchCategory category : MatchCategory.values()) {
            stats.put(category, 0);
        }
        for (FileScanResult fileResult : fileResults) {
            for (CodeMatch match : fileResult.getMatches()) {
                stats.merge(match.getCategory(), 1, Integer::sum);
            }
        }
        stats.entrySet().removeIf(entry -> entry.getValue() == 0);
        return stats;
    }

    @Override
    public String toString() {
        return String.format(
                "ProjectScanResult{root=%s, files=%d, matchedFiles=%d, totalMatches=%d, duration=%s}",
                projectRoot, getTotalFileCount(), getMatchedFileCount(),
                getTotalMatchCount(), getScanDuration());
    }
}
