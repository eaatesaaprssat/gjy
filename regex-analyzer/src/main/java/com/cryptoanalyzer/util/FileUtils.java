package com.cryptoanalyzer.util;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 文件操作工具类。
 */
public final class FileUtils {

    private static final Logger log = LoggerFactory.getLogger(FileUtils.class);

    private FileUtils() {
    }

    /**
     * 获取文件扩展名（不含点）
     *
     * @param filePath 文件路径
     * @return 扩展名，无扩展名时返回空字符串
     */
    public static String getExtension(Path filePath) {
        String fileName = filePath.getFileName().toString();
        int dotIndex = fileName.lastIndexOf('.');
        if (dotIndex <= 0 || dotIndex == fileName.length() - 1) {
            return "";
        }
        return fileName.substring(dotIndex + 1);
    }

    /**
     * 安全读取文件全部行，自动尝试 UTF-8 与 GBK 编码
     *
     * @param filePath 文件路径
     * @return 文件行列表
     * @throws IOException 读取失败时抛出
     */
    public static List<String> readAllLines(Path filePath) throws IOException {
        try {
            return Files.readAllLines(filePath, StandardCharsets.UTF_8);
        } catch (IOException utf8Error) {
            log.debug("UTF-8 读取失败，尝试 GBK: {}", filePath);
            return Files.readAllLines(filePath, Charset.forName("GBK"));
        }
    }

    /**
     * 获取文件大小，文件不存在或无法访问时返回 -1
     */
    public static long getFileSize(Path filePath) {
        try {
            return Files.size(filePath);
        } catch (IOException e) {
            return -1;
        }
    }

    /**
     * 将绝对路径转换为相对于项目根目录的路径字符串。
     */
    public static String toRelativePath(Path projectRoot, Path filePath) {
        try {
            return projectRoot.relativize(filePath).toString().replace('\\', '/');
        } catch (IllegalArgumentException e) {
            return filePath.toString();
        }
    }
}
