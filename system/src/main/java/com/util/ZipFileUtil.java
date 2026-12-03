package com.util;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.*;
import java.nio.file.*;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * ZIP文件处理工具类
 * 支持ZIP文件解压到指定目录
 * 附带安全防护：拦截路径遍历攻击、跨平台路径兼容
 * 配套辅助方法：文件数量递归统计、ZIP后缀校验
 */
public final class ZipFileUtil {
    /**
     * SLF4J日志打印对象，用于输出解压过程日志、异常告警、执行结果
     */
    private static final Logger log = LoggerFactory.getLogger(ZipFileUtil.class);

    /**
     * 文件读写缓冲区大小，8192字节=8KB，平衡IO读写性能与内存占用
     */
    private static final int BUFFER_SIZE = 8192;

    /**
     * 私有无参构造方法
     * 工具类全部为静态方法，禁止外部实例化该工具类
     */
    private ZipFileUtil() {
    }

    /**
     * 解压ZIP文件到指定目录
     * 核心逻辑：遍历ZIP内部所有条目，区分目录/文件分别创建写入，内置路径穿越安全校验
     * @param zipFilePath ZIP压缩文件的完整Path路径对象
     * @param destDir 解压后文件存放的目标根目录Path对象
     * @return String 解压包内第一层根目录名称；若压缩包直接平铺文件，则返回去掉.zip后缀的压缩包文件名
     * @throws IOException 文件不存在、目录创建失败、文件读写IO异常、压缩包无有效内容时抛出IO异常
     */
    public static String unzipFile(Path zipFilePath, Path destDir) throws IOException {
        // 打印日志，记录本次解压的源文件路径与目标存放目录
        log.info("开始解压ZIP文件：{} 到目录：{}", zipFilePath, destDir);

        // 前置校验：判断待解压的ZIP文件物理上是否存在
        if (!Files.exists(zipFilePath)) {
            throw new IOException("ZIP文件不存在：" + zipFilePath);
        }

        // 自动创建目标解压目录，若目录已存在不会报错，多级目录会递归生成
        Files.createDirectories(destDir);

        // 用于存储压缩包第一层根文件夹名称，作为方法返回值
        String rootFolderName = null;
        // 统计本次解压成功的实体文件总数（不含目录）
        int fileCount = 0;

        // 带资源自动关闭的try语法：ZipInputStream、BufferedInputStream执行完毕后自动释放流资源
        try (ZipInputStream zis = new ZipInputStream(
                new BufferedInputStream(Files.newInputStream(zipFilePath)))) {

            // 循环读取ZIP内每一个条目（文件/文件夹）
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                // 获取当前条目的原始内部路径名称
                String entryName = entry.getName();

                // 跨平台路径兼容处理：统一将Windows反斜杠路径转为Linux标准正斜杠，避免路径解析错乱
                entryName = entryName.replace("\\", "/");

                // 安全校验：拦截包含".."的路径，防止路径遍历（目录穿越）漏洞攻击
                // 恶意压缩包可通过../../等字符读取系统任意文件，此处直接跳过危险条目
                if (entryName.contains("..")) {
                    log.warn("跳过不安全的ZIP条目：{}", entryName);
                    continue;
                }

                // 仅第一次循环时解析压缩包根目录名称
                if (rootFolderName == null) {
                    // 查找第一个斜杠位置，区分第一层文件夹
                    int firstSlash = entryName.indexOf("/");
                    if (firstSlash > 0) {
                        // 截取第一个斜杠前的字符串作为根文件夹名
                        rootFolderName = entryName.substring(0, firstSlash);
                    } else if (!entry.isDirectory()) {
                        // 场景：压缩包内没有外层文件夹，直接存放零散文件
                        // 获取压缩包文件名，并移除末尾.zip后缀作为虚拟根目录名称
                        rootFolderName = zipFilePath.getFileName().toString()
                                .replaceFirst("(?i)\\.zip$", "");
                    }
                }

                // 拼接当前条目在本地磁盘的完整目标路径
                Path normalizedRoot = destDir.toAbsolutePath().normalize();
                Path targetPath = normalizedRoot.resolve(entryName).normalize();
                if (!targetPath.startsWith(normalizedRoot) || targetPath.equals(normalizedRoot)) {
                    throw new IOException("ZIP条目超出上传目录");
                }

                // 判断当前条目是文件夹
                if (entry.isDirectory()) {
                    // 递归创建层级目录
                    Files.createDirectories(targetPath);
                } else {
                    // 当前条目是实体文件，先确保文件所在父目录一定存在
                    Files.createDirectories(targetPath.getParent());

                    // 缓冲输出流写入解压后的文件，try自动关闭输出流
                    try (BufferedOutputStream bos = new BufferedOutputStream(
                            Files.newOutputStream(targetPath))) {
                        // 定义读写缓冲字节数组
                        byte[] buffer = new byte[BUFFER_SIZE];
                        int len;
                        // 循环从ZIP输入流读取字节，写入本地输出流
                        while ((len = zis.read(buffer)) > 0) {
                            bos.write(buffer, 0, len);
                        }
                        // 成功解压一个文件，计数器自增
                        fileCount++;
                    }
                }

                // 关闭当前ZipEntry资源，释放本条目的流指针，准备读取下一个条目
                zis.closeEntry();
            }
        }

        // 解压完成，打印执行日志：总文件数、根目录名称
        log.info("ZIP解压完成，共解压{}个文件，根文件夹：{}", fileCount, rootFolderName);

        // 兜底校验：压缩包为空、无有效内容时抛出异常
        if (rootFolderName == null) {
            throw new IOException("无法识别ZIP文件结构，请确保ZIP文件包含有效内容");
        }

        // 返回解析得到的压缩包根目录名称
        return rootFolderName;
    }

    /**
     * 统计指定目录下所有实体文件的总数量（递归遍历全部子文件夹）
     * @param dir 需要统计的目标目录Path对象
     * @return int 目录下所有普通文件总数；目录不存在/不是文件夹直接返回0
     * @throws IOException 遍历文件树时发生文件读取异常抛出
     */
    public static int countFiles(Path dir) throws IOException {
        // 前置判断：路径不存在 OR 路径不是文件夹，直接返回0
        if (!Files.exists(dir) || !Files.isDirectory(dir)) {
            return 0;
        }

        // Files.walk递归遍历目录下所有文件节点，过滤只保留普通文件并统计数量
        return (int) Files.walk(dir)
                .filter(Files::isRegularFile)
                .count();
    }

    /**
     * 文件后缀校验工具方法：判断文件名是否为zip压缩包
     * 大小写不敏感，.ZIP/.Zip/.zip均判定为压缩文件
     * @param filename 待校验的文件名字符串
     * @return boolean true=是zip文件；false=非zip文件/文件名为null
     */
    public static boolean isZipFile(String filename) {
        // 文件名为空直接返回false
        if (filename == null) {
            return false;
        }
        // 统一转为小写后判断是否以.zip结尾
        return filename.toLowerCase().endsWith(".zip");
    }

    /**
     * 通过文件魔数（文件头）判断是否为ZIP文件
     * ZIP文件的前4个字节为：0x50 0x4B 0x03 0x04（PK\003\004）
     * @param file 待检测的MultipartFile对象
     * @return boolean true=是ZIP文件；false=不是ZIP文件或读取失败
     */
    public static boolean isZipFileByMagicNumber(org.springframework.web.multipart.MultipartFile file) {
        if (file == null || file.isEmpty()) {
            return false;
        }
        
        try (InputStream is = file.getInputStream()) {
            byte[] header = new byte[4];
            int bytesRead = is.read(header);
            
            // 检查是否成功读取4个字节
            if (bytesRead < 4) {
                return false;
            }
            
            // ZIP文件魔数：50 4B 03 04（十六进制）
            return header[0] == 0x50 && 
                   header[1] == 0x4B && 
                   header[2] == 0x03 && 
                   header[3] == 0x04;
        } catch (IOException e) {
            log.error("读取文件魔数失败", e);
            return false;
        }
    }

    /**
     * 综合判断文件是否为ZIP压缩包
     * 同时检查文件名后缀和文件魔数，任一条件满足即判定为ZIP文件
     * @param filename 文件名
     * @param file MultipartFile对象
     * @return boolean true=是ZIP文件；false=不是ZIP文件
     */
    public static boolean isZipFileComprehensive(String filename, org.springframework.web.multipart.MultipartFile file) {
        // 先检查文件名后缀
        boolean byName = isZipFile(filename);
        // 再检查文件魔数
        boolean byContent = isZipFileByMagicNumber(file);
        
        log.info("ZIP文件检测 - 文件名：{}，后缀判断：{}，魔数判断：{}", filename, byName, byContent);
        
        // 任一条件满足即认为是ZIP文件
        return byName || byContent;
    }
}