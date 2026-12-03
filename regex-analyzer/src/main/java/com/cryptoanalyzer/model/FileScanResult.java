package com.cryptoanalyzer.model;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * 单个文件的扫描结果
 * <p>
 * 包含文件路径、文件类型以及该文件中所有密码相关的代码匹配项。
 * </p>
 */
public class FileScanResult {

    /** 被扫描文件的绝对路径 */
    private final Path filePath;

    /** 文件扩展名（不含点），如 java、xml、yml */
    private final String fileExtension;

    /** 该文件中发现的所有匹配项 */
    private final List<CodeMatch> matches;

    /** 扫描过程中是否发生错误 */
    private final boolean scanError;

    /** 扫描错误信息（若有） */
    private final String errorMessage;

    /** 文件大小（字节） */
    private final long fileSizeBytes;

    public FileScanResult(Path filePath, String fileExtension, List<CodeMatch> matches,
                          long fileSizeBytes) {
        this(filePath, fileExtension, matches, fileSizeBytes, false, null);
    }

    public FileScanResult(Path filePath, String fileExtension, List<CodeMatch> matches,
                          long fileSizeBytes, boolean scanError, String errorMessage) {
        this.filePath = filePath;
        this.fileExtension = fileExtension;
        this.matches = new ArrayList<>(matches);
        Collections.sort(this.matches);
        this.fileSizeBytes = fileSizeBytes;
        this.scanError = scanError;
        this.errorMessage = errorMessage;
    }

    public Path getFilePath() {
        return filePath;
    }

    public String getFileExtension() {
        return fileExtension;
    }

    public List<CodeMatch> getMatches() {
        return Collections.unmodifiableList(matches);
    }

    public boolean hasMatches() {
        return !matches.isEmpty();
    }

    public int getMatchCount() {
        return matches.size();
    }

    public boolean isScanError() {
        return scanError;
    }

    public String getErrorMessage() {
        return errorMessage;
    }

    public long getFileSizeBytes() {
        return fileSizeBytes;
    }

    @Override
    public String toString() {
        return String.format("FileScanResult{path=%s, matches=%d, error=%s}",
                filePath, matches.size(), scanError);
    }
}
