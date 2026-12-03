package com.cryptoanalyzer.model;

import com.cryptoanalyzer.config.ScannerConfig;

import java.nio.file.Path;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * 扫描上下文，在一次项目扫描过程中传递状态与配置
 * <p>
 * 由 ProjectScanner 创建并传递给 DirectoryScanner 和 JavaFileScanner，
 * 用于共享配置、统计计数以及扫描进度信息。
 * </p>
 */
public class ScanContext {

    /** 项目根目录 */
    private final Path projectRoot;

    /** 扫描器配置 */
    private final ScannerConfig config;

    /** 已跳过的目录计数 */
    private final AtomicInteger skippedDirectoryCount = new AtomicInteger(0);

    /** 已跳过的文件计数 */
    private final AtomicInteger skippedFileCount = new AtomicInteger(0);

    /** 扫描出错的文件计数 */
    private final AtomicInteger errorFileCount = new AtomicInteger(0);

    /** 已扫描文件计数 */
    private final AtomicInteger scannedFileCount = new AtomicInteger(0);

    public ScanContext(Path projectRoot, ScannerConfig config) {
        this.projectRoot = projectRoot;
        this.config = config;
    }

    // 成员方法

    public Path getProjectRoot() {
        return projectRoot;
    }

    public ScannerConfig getConfig() {
        return config;
    }

    public void incrementSkippedDirectory() {
        skippedDirectoryCount.incrementAndGet();
    }

    public void incrementSkippedFile() {
        skippedFileCount.incrementAndGet();
    }

    public void incrementErrorFile() {
        errorFileCount.incrementAndGet();
    }

    public void incrementScannedFile() {
        scannedFileCount.incrementAndGet();
    }

    public int getSkippedDirectoryCount() {
        return skippedDirectoryCount.get();
    }

    public int getSkippedFileCount() {
        return skippedFileCount.get();
    }

    public int getErrorFileCount() {
        return errorFileCount.get();
    }

    public int getScannedFileCount() {
        return scannedFileCount.get();
    }
}
