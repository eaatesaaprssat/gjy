package com.util;

import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.InvalidPathException;

/**
 * 业务系统源码文件夹存储路径工具。
 * 磁盘上保存完整目录树，数据库 biz_system.code 仅存相对路径。
 */
public final class UploadStorageUtil {

    /** 可通过 JVM 参数 -Dupload.base.dir 覆盖 */
    private static final Path BASE_DIR = Paths.get(
            System.getProperty("upload.base.dir", "C:\\Users\\郭俊义\\Desktop\\数据安全与密码应用安全测评系统\\7.1静态模块调研\\test_code\\load_code")
    ).toAbsolutePath().normalize();

    private UploadStorageUtil() {
    }

    public static Path getBaseDir() {
        return BASE_DIR;
    }

    /** 将数据库中的相对/绝对路径解析为磁盘绝对路径 */
    public static Path resolveAbsolutePath(String storedPath) {
        if (storedPath == null || storedPath.isBlank()) {
            throw new IllegalArgumentException("源码路径为空");
        }
        if (storedPath.indexOf('\n') >= 0 || storedPath.indexOf('\r') >= 0) {
            throw new IllegalArgumentException("历史记录保存的是源码内容，请编辑业务系统并重新上传文件");
        }
        Path path;
        try {
            path = Paths.get(storedPath.trim());
        } catch (InvalidPathException e) {
            throw new IllegalArgumentException("文件路径无效，请编辑业务系统并重新上传文件");
        }
        if (path.isAbsolute()) {
            return path.normalize();
        }
        Path resolved = BASE_DIR.resolve(path).normalize();
        if (!resolved.startsWith(BASE_DIR)) {
            throw new IllegalArgumentException("上传文件路径超出存储目录，请重新上传文件");
        }
        return resolved;
    }

    /** 将磁盘绝对路径转为相对路径（用于入库） */
    public static String toRelativePath(Path absolutePath) {
        Path normalized = absolutePath.toAbsolutePath().normalize();
        if (normalized.startsWith(BASE_DIR)) {
            return BASE_DIR.relativize(normalized).toString().replace("\\", "/");
        }
        return normalized.toString().replace("\\", "/");
    }

    public static String getBaseDirDisplay() {
        return BASE_DIR.toString();
    }
}
