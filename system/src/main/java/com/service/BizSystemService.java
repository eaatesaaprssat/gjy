package com.service;
import com.entity.BizSystem;
import com.mapper.BizSystemMapper;
import com.util.ZipFileUtil;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.web.multipart.MultipartFile;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import com.util.CodeLanguageUtil;
import com.util.UploadStorageUtil;

@Service
public class BizSystemService {
    private static final Logger log = LoggerFactory.getLogger(BizSystemService.class);

    @Autowired
    private BizSystemMapper bizSystemMapper;

    public List<BizSystem> getAllSystem() {
        List<BizSystem> systems = bizSystemMapper.selectAllSystem();
        for (BizSystem system : systems) {
            restoreFolderName(system);
            system.setCodeLanguages(describeFiles(system));
        }
        return systems;
    }

    public boolean hasCatalog(BizSystem system) {
        try {
            Path catalog = findCatalog(system);
            return catalog != null && CodeLanguageUtil.validCatalog(catalog);
        } catch (IOException | IllegalArgumentException | SecurityException ex) {
            return false;
        }
    }

    public Path findCatalog(BizSystem system) throws IOException {
        if (system.getCode() != null && !system.getCode().isBlank()) {
            var local = UploadStorageUtil.resolveAbsolutePath(system.getCode()).resolve("data-catalog.json");
            if (Files.isRegularFile(local) && CodeLanguageUtil.validCatalog(local)) return local;
        }
        BizSystem config = Integer.valueOf(2).equals(system.getSystemType()) ? system :
                bizSystemMapper.selectLatestCatalogByName(system.getSystemName());
        if (config == null || config.getCode() == null || config.getCode().isBlank()) return null;
        var root = UploadStorageUtil.resolveAbsolutePath(config.getCode());
        if (!Files.isDirectory(root)) return null;
        try (var paths = Files.walk(root)) {
            var files = paths.filter(f -> CodeLanguageUtil.isCatalog(root, f))
                    .filter(f -> f.getFileName().toString().toLowerCase(java.util.Locale.ROOT).endsWith(".json")).toList();
            if (files.size() == 1) return files.get(0);
            var named = files.stream().filter(f -> f.getFileName().toString().equals("data-catalog.json")).toList();
            if (named.size() == 1) return named.get(0);
            if (!files.isEmpty()) throw new IllegalArgumentException("同名配置中需要唯一一份敏感数据清单");
            return null;
        }
    }

    public BizSystem getSystemById(Integer id) {
        return bizSystemMapper.selectSystemById(id);
    }

    @org.springframework.transaction.annotation.Transactional(rollbackFor = Exception.class)
    public int addSystem(BizSystem system, MultipartFile[] codeFiles) throws IOException {
        validateType(system);
        validateName(system, null);
        boolean hasValidFolder = false;
        String originalFolderName = "";
        int fileCount = 0;
        String savedRelativePath = "";

        if (codeFiles != null && codeFiles.length > 0) {
            Path baseDir = userUploadDirectory();
            Files.createDirectories(baseDir);

            // 兼容浏览器差异（尤其是 Windows/Edge）：不要依赖 codeFiles.length==1
            // 只要“有效文件”（非空且有文件名）只有一个，就按“单文件上传”处理；优先尝试按ZIP解压（失败再回退到普通文件保存）
            MultipartFile[] effectiveFiles = Arrays.stream(codeFiles)
                    .filter(f -> f != null && !f.isEmpty())
                    .filter(f -> f.getOriginalFilename() != null && !f.getOriginalFilename().isBlank())
                    .peek(file -> validateUploadName(file.getOriginalFilename()))
                    .toArray(MultipartFile[]::new);

            if (effectiveFiles.length == 1) {
                MultipartFile singleFile = effectiveFiles[0];
                if (!ZipFileUtil.isZipFileByMagicNumber(singleFile)) {
                    long stamp = nextUploadStamp();
                    saveSingleFileAsNormal(baseDir, stamp, singleFile);
                    return bizSystemMapper.insertSystem(applyNewUploadResult(system, stamp + "_codeFolder", "上传文件", 1));
                }
                log.info("检测到单文件上传：{}", singleFile.getOriginalFilename());

                // 生成唯一的临时ZIP文件路径
                long timestamp = nextUploadStamp();
                Path tempZipPath = baseDir.resolve(timestamp + "_temp.zip");

                try {
                    // 保存到临时位置（先落盘，便于统一按ZIP解压尝试）
                    singleFile.transferTo(tempZipPath.toFile());

                    // 解压到临时目录（即使浏览器识别异常，也“直接尝试解压”；失败再回退）
                    Path tempExtractDir = baseDir.resolve(timestamp + "_temp_extract");
                    String rootFolderName;
                    try {
                        log.info("单文件上传：直接尝试按ZIP解压：{}", singleFile.getOriginalFilename());
                        rootFolderName = ZipFileUtil.unzipFile(tempZipPath, tempExtractDir);
                    } catch (java.util.zip.ZipException ze) {
                        // 非ZIP或损坏ZIP：回退到普通文件保存
                        log.warn("单文件解压失败（非ZIP或ZIP损坏），回退为普通文件保存：{}", singleFile.getOriginalFilename(), ze);
                        saveSingleFileAsNormal(baseDir, timestamp, singleFile);
                        originalFolderName = "零散文件";
                        savedRelativePath = timestamp + "_codeFolder";
                        fileCount = 1;
                        hasValidFolder = true;
                        return bizSystemMapper.insertSystem(applyNewUploadResult(system, savedRelativePath, originalFolderName, fileCount));
                    }

                    // 使用原始文件夹名创建最终目标目录（带时间戳避免重名）
                    String finalFolderName = timestamp + "_" + rootFolderName;
                    Path finalDir = baseDir.resolve(finalFolderName);

                    // 获取解压后的根目录路径
                    Path extractedRootPath = tempExtractDir.resolve(rootFolderName);

                    // 将解压后的文件夹移动到最终位置
                    if (Files.exists(extractedRootPath) && Files.isDirectory(extractedRootPath)) {
                        Files.move(extractedRootPath, finalDir);
                        log.info("已将解压文件夹从 {} 移动到 {}", extractedRootPath, finalDir);
                    } else {
                        // 如果没有外层文件夹，直接重命名临时解压目录
                        Files.move(tempExtractDir, finalDir);
                        log.info("直接重命名临时目录到 {}", finalDir);
                    }

                    // 清理临时解压目录（如果还存在）
                    if (Files.exists(tempExtractDir)) {
                        deleteDirectory(tempExtractDir.toFile());
                    }

                    // 统计解压后的文件数量
                    fileCount = ZipFileUtil.countFiles(finalDir);

                    // 设置原始文件夹名称
                    originalFolderName = rootFolderName;

                    // 设置保存的相对路径（使用最终的文件夹名）
                    savedRelativePath = finalFolderName;

                    hasValidFolder = true;

                    log.info("ZIP文件解压成功，文件夹：{}，文件数：{}，保存路径：{}", rootFolderName, fileCount, savedRelativePath);
                } catch (Exception e) {
                    log.error("单文件上传处理失败", e);
                    throw new IOException("文件处理失败：" + e.getMessage(), e);
                } finally {
                    // 删除临时ZIP文件
                    try {
                        if (Files.exists(tempZipPath)) {
                            Files.delete(tempZipPath);
                            log.info("临时ZIP文件已删除：{}", tempZipPath);
                        }
                    } catch (IOException e) {
                        log.warn("删除临时ZIP文件失败：{}", tempZipPath, e);
                    }
                }

            } else {
                // 原有的文件夹上传逻辑
                log.info("检测到文件夹上传，文件数：{}", codeFiles.length);

                String saveRootFolderName = null;

                for (MultipartFile file : codeFiles) {
                    if (file.isEmpty()) continue;
                    String relativePath = file.getOriginalFilename();
                    if (relativePath == null || relativePath.isBlank()) continue;

                    String formatPath = relativePath.replace("\\", "/");
                    int firstSlashIndex = formatPath.indexOf("/");

                    if (firstSlashIndex > 0) {
                        String originalRoot = formatPath.substring(0, firstSlashIndex);
                        originalFolderName = originalRoot;
                        if (saveRootFolderName == null) {
                            saveRootFolderName = nextUploadStamp() + "_" + originalRoot;
                        }
                        formatPath = saveRootFolderName + formatPath.substring(firstSlashIndex);
                    } else {
                        originalFolderName = "零散文件";
                        if (saveRootFolderName == null) {
                            saveRootFolderName = nextUploadStamp() + "_codeFolder";
                        }
                        formatPath = saveRootFolderName + "/" + formatPath;
                    }

                    Path savePath = baseDir.resolve(formatPath.replace("\\", "/")).normalize();
                    if (!savePath.startsWith(baseDir)) throw new IllegalArgumentException("文件路径超出当前账户目录");
                    Files.createDirectories(savePath.getParent());
                    try {
                        file.transferTo(savePath.toFile());
                        fileCount++;
                        hasValidFolder = true;
                    } catch (Exception e) {
                        log.error("文件保存失败：{}", relativePath, e);
                    }
                }

                if (hasValidFolder && saveRootFolderName != null) {
                    savedRelativePath = saveRootFolderName;
                }
            }
        }

        if (hasValidFolder) {
            applyNewUploadResult(system, savedRelativePath, originalFolderName, fileCount);
        } else {
            system.setAccessStatus(0);
        }

        return bizSystemMapper.insertSystem(system);
    }

    @org.springframework.transaction.annotation.Transactional(rollbackFor = Exception.class)
    public int editSystem(BizSystem system, MultipartFile[] codeFiles, Integer oldAccessStatus) throws IOException {
        validateType(system);
        validateName(system, system.getId());
        if (bizSystemMapper.lockSystem(system.getId()) == null) throw new IllegalArgumentException("业务系统不存在");
        if (bizSystemMapper.countRunningTasks(system.getId()) > 0)
            throw new IllegalStateException("系统正在测评，请在测评结束后新增文件");
        boolean hasNewFolder = false;
        String newOriginalFolderName = "";
        int newFileCount = 0;
        String newSavedRelativePath = "";

        if (codeFiles != null && codeFiles.length > 0) {
            Path baseDir = userUploadDirectory();
            Files.createDirectories(baseDir);

            MultipartFile[] effectiveFiles = Arrays.stream(codeFiles)
                    .filter(f -> f != null && !f.isEmpty())
                    .filter(f -> f.getOriginalFilename() != null && !f.getOriginalFilename().isBlank())
                    .peek(file -> validateUploadName(file.getOriginalFilename()))
                    .toArray(MultipartFile[]::new);

            if (effectiveFiles.length == 1) {
                MultipartFile singleFile = effectiveFiles[0];
                if (!ZipFileUtil.isZipFileByMagicNumber(singleFile)) {
                    long stamp = nextUploadStamp();
                    saveSingleFileAsNormal(baseDir, stamp, singleFile);
                    BizSystem old = bizSystemMapper.selectSystemById(system.getId());
                    applyNewUploadResult(system, stamp + "_codeFolder", "上传文件", 1);
                    return appendUploadedFiles(system, old);
                }
                log.info("编辑模式：检测到单文件上传：{}", singleFile.getOriginalFilename());

                // 生成唯一的临时ZIP文件路径
                long timestamp = nextUploadStamp();
                Path tempZipPath = baseDir.resolve(timestamp + "_temp.zip");

                try {
                    // 保存文件到临时位置（统一按ZIP解压尝试）
                    singleFile.transferTo(tempZipPath.toFile());

                    // 先解压到临时目录
                    Path tempExtractDir = baseDir.resolve(timestamp + "_temp_extract");

                    // 解压ZIP文件，获取根文件夹名称
                    String rootFolderName;
                    try {
                        log.info("编辑模式：单文件上传：直接尝试按ZIP解压：{}", singleFile.getOriginalFilename());
                        rootFolderName = ZipFileUtil.unzipFile(tempZipPath, tempExtractDir);
                    } catch (java.util.zip.ZipException ze) {
                        // 非ZIP或损坏ZIP：回退到普通文件保存
                        log.warn("编辑模式：单文件解压失败（非ZIP或ZIP损坏），回退为普通文件保存：{}", singleFile.getOriginalFilename(), ze);
                        saveSingleFileAsNormal(baseDir, timestamp, singleFile);
                        newOriginalFolderName = "零散文件";
                        newSavedRelativePath = timestamp + "_codeFolder";
                        newFileCount = 1;
                        hasNewFolder = true;
                        // 删除旧目录
                        BizSystem old = bizSystemMapper.selectSystemById(system.getId());
                        applyNewUploadResult(system, newSavedRelativePath, newOriginalFolderName, newFileCount);
                        return appendUploadedFiles(system, old);
                    }

                    // 使用原始文件夹名创建最终目标目录（带时间戳避免重名）
                    String finalFolderName = timestamp + "_" + rootFolderName;
                    Path finalDir = baseDir.resolve(finalFolderName);

                    // 获取解压后的根目录路径
                    Path extractedRootPath = tempExtractDir.resolve(rootFolderName);

                    // 将解压后的文件夹移动到最终位置
                    if (Files.exists(extractedRootPath) && Files.isDirectory(extractedRootPath)) {
                        Files.move(extractedRootPath, finalDir);
                        log.info("已将解压文件夹从 {} 移动到 {}", extractedRootPath, finalDir);
                    } else {
                        // 如果没有外层文件夹，直接重命名临时解压目录
                        Files.move(tempExtractDir, finalDir);
                        log.info("直接重命名临时目录到 {}", finalDir);
                    }

                    // 清理临时解压目录（如果还存在）
                    if (Files.exists(tempExtractDir)) {
                        deleteDirectory(tempExtractDir.toFile());
                    }

                    // 统计解压后的文件数量
                    newFileCount = ZipFileUtil.countFiles(finalDir);

                    // 设置原始文件夹名称
                    newOriginalFolderName = rootFolderName;

                    // 设置保存的相对路径（使用最终的文件夹名）
                    newSavedRelativePath = finalFolderName;

                    hasNewFolder = true;

                    log.info("编辑模式：ZIP文件解压成功，文件夹：{}，文件数：{}，保存路径：{}", rootFolderName, newFileCount, newSavedRelativePath);

                } catch (Exception e) {
                    log.error("ZIP文件处理失败", e);
                    throw new IOException("ZIP文件解压失败：" + e.getMessage(), e);
                } finally {
                    // 删除临时ZIP文件
                    try {
                        if (Files.exists(tempZipPath)) {
                            Files.delete(tempZipPath);
                        }
                    } catch (IOException e) {
                        log.warn("删除临时ZIP文件失败：{}", tempZipPath, e);
                    }
                }

            } else {
                // 原有的文件夹上传逻辑
                log.info("编辑模式：检测到文件夹上传，文件数：{}", codeFiles.length);

                String saveRootFolderName = null;

                for (MultipartFile file : codeFiles) {
                    if (file.isEmpty()) continue;
                    String relativePath = file.getOriginalFilename();
                    if (relativePath == null || relativePath.isBlank()) continue;

                    String formatPath = relativePath.replace("\\", "/");
                    int firstSlashIndex = formatPath.indexOf("/");

                    if (firstSlashIndex > 0) {
                        String originalRoot = formatPath.substring(0, firstSlashIndex);
                        newOriginalFolderName = originalRoot;
                        if (saveRootFolderName == null) {
                            saveRootFolderName = nextUploadStamp() + "_" + originalRoot;
                        }
                        formatPath = saveRootFolderName + formatPath.substring(firstSlashIndex);
                    } else {
                        newOriginalFolderName = "零散文件";
                        if (saveRootFolderName == null) {
                            saveRootFolderName = nextUploadStamp() + "_codeFolder";
                        }
                        formatPath = saveRootFolderName + "/" + formatPath;
                    }

                    Path savePath = baseDir.resolve(formatPath.replace("\\", "/")).normalize();
                    if (!savePath.startsWith(baseDir)) throw new IllegalArgumentException("文件路径超出当前账户目录");
                    Files.createDirectories(savePath.getParent());
                    file.transferTo(savePath.toFile());
                    newFileCount++;
                    hasNewFolder = true;
                }

                if (hasNewFolder && saveRootFolderName != null) {
                    newSavedRelativePath = saveRootFolderName;
                }
            }
        }

        if (hasNewFolder) {
            applyNewUploadResult(system, newSavedRelativePath, newOriginalFolderName, newFileCount);

            BizSystem old = bizSystemMapper.selectSystemById(system.getId());
            return appendUploadedFiles(system, old);
        } else {
            BizSystem old = bizSystemMapper.selectSystemById(system.getId());
            system.setCode(old.getCode());
            system.setFolderName(old.getFolderName());
            system.setFileCount(old.getFileCount());
            system.setCodeLanguages(describeFiles(system));
            if (Integer.valueOf(2).equals(system.getSystemType()) && old.getCode() != null && !old.getCode().isBlank()
                    && !Integer.valueOf(1).equals(system.getFileCount()))
                throw new IllegalArgumentException("请上传唯一一份符合数据清单格式的 JSON 文件");
            system.setAccessStatus(oldAccessStatus);
        }

        return bizSystemMapper.updateSystem(system);
    }

    private int appendUploadedFiles(BizSystem system, BizSystem previous) throws IOException {
        if (previous == null) throw new IllegalArgumentException("业务系统不存在");
        Path destination = UploadStorageUtil.resolveAbsolutePath(system.getCode());
        if (previous.getCode() != null && !previous.getCode().isBlank()) {
            Path original = UploadStorageUtil.resolveAbsolutePath(previous.getCode());
            if (Files.isDirectory(original)) {
                try (var paths = Files.walk(original)) {
                    for (Path source : paths.filter(Files::isRegularFile).toList()) {
                        Path target = destination.resolve(original.relativize(source));
                        if (Files.exists(target)) {
                            if (Files.mismatch(source, target) != -1)
                                throw new IllegalArgumentException("文件已存在且内容不同，请重命名后上传：" + original.relativize(source));
                        } else {
                            Files.createDirectories(target.getParent());
                            Files.copy(source, target);
                        }
                    }
                }
            }
        }
        var profile = CodeLanguageUtil.detectProfile(destination, system.getSystemType());
        if (Integer.valueOf(2).equals(system.getSystemType()) && profile.configFiles() != 1)
            throw new IllegalArgumentException("配置文件需要唯一一份有效 JSON 数据清单");
        restoreFolderName(previous);
        if (system.getFolderName() == null || java.util.Set.of("上传文件", "零散文件").contains(system.getFolderName()))
            system.setFolderName(previous.getFolderName());
        system.setFileCount(profile.totalFiles());
        system.setCodeLanguages(profile.languageText());
        return bizSystemMapper.updateSystem(system);
    }

    @org.springframework.transaction.annotation.Transactional
    public int deleteSystem(Integer id) {
        BizSystem system = bizSystemMapper.lockSystem(id);
        if (system == null) return 0;
        if (bizSystemMapper.countRunningTasks(id) > 0) {
            throw new IllegalStateException("该系统有正在执行的测评任务，请在任务结束后删除");
        }
        bizSystemMapper.deleteSystemAlarms(id);
        bizSystemMapper.deleteSystemReports(id);
        bizSystemMapper.deleteSystemTasks(id);
        int rows = bizSystemMapper.deleteSystem(id);
        if (rows > 0 && system.getCode() != null && !system.getCode().isBlank()) {
            org.springframework.transaction.support.TransactionSynchronizationManager.registerSynchronization(
                    new org.springframework.transaction.support.TransactionSynchronization() {
                        public void afterCommit() { deleteStoredDirectory(system.getCode()); }
                    });
        }
        return rows;
    }

    private static void restoreFolderName(BizSystem system) {
        if (system.getCode() == null || system.getFolderName() != null
                && !java.util.Set.of("上传文件", "零散文件").contains(system.getFolderName())) return;
        try {
            String stored = UploadStorageUtil.resolveAbsolutePath(system.getCode()).getFileName().toString();
            String original = stored.replaceFirst("^\\d+_", "");
            if (!original.equals(stored) && !original.equals("codeFolder"))
                system.setFolderName(original);
        } catch (IllegalArgumentException ex) {
            // Invalid historical paths are reported by describeFiles.
        }
    }

    private static String describeFiles(BizSystem system) {
        if (!Integer.valueOf(1).equals(system.getSystemType()) && !Integer.valueOf(2).equals(system.getSystemType()))
            return "请编辑并选择业务系统或配置文件";
        if (system.getCode() == null || system.getCode().isBlank()) return "";
        try {
            Path path = UploadStorageUtil.resolveAbsolutePath(system.getCode());
            if (!Files.isDirectory(path)) return "目录不可用，请重新上传";
            var profile = CodeLanguageUtil.detectProfile(path, system.getSystemType());
            system.setFileCount(profile.totalFiles());
            return profile.languageText();
        } catch (IllegalArgumentException | SecurityException e) {
            return "历史文件记录无效，请重新上传";
        }
    }

    private void deleteStoredDirectory(String stored) {
        try {
            Path path = UploadStorageUtil.resolveAbsolutePath(stored);
            Path base = UploadStorageUtil.getBaseDir();
            if (path.startsWith(base) && !path.equals(base)) deleteDirectory(path.toFile());
        } catch (IllegalArgumentException | SecurityException e) {
            log.warn("跳过无效历史文件记录的目录清理");
        }
    }

    private static void deleteDirectory(File dir) {
        if (!dir.exists() || !dir.isDirectory()) return;
        File[] files = dir.listFiles();
        if (files != null) {
            for (File file : files) {
                if (file.isDirectory()) {
                    deleteDirectory(file);
                } else {
                    file.delete();
                }
            }
        }
        dir.delete();
    }

    private static void saveSingleFileAsNormal(Path baseDir, long timestamp, MultipartFile file) throws IOException {
        String originalFilename = file.getOriginalFilename();
        String safeName = (originalFilename == null || originalFilename.isBlank()) ? "upload.bin" : originalFilename;
        safeName = safeName.replace("\\", "/");
        int lastSlash = safeName.lastIndexOf('/');
        if (lastSlash >= 0) {
            safeName = safeName.substring(lastSlash + 1);
        }
        Path folder = baseDir.resolve(timestamp + "_codeFolder");
        Files.createDirectories(folder);
        Path target = folder.resolve(safeName);
        file.transferTo(target.toFile());
    }

    private static void validateType(BizSystem system) {
        if (system.getSystemType() == null || system.getSystemType() < 1 || system.getSystemType() > 2)
            throw new IllegalArgumentException("请选择业务系统或配置文件");
    }

    public boolean nameExists(String name, Integer type, Integer id) {
        return name != null && !name.isBlank() && type != null
                && bizSystemMapper.countSameName(name.trim(), type, id) > 0;
    }

    private void validateName(BizSystem system, Integer id) {
        if (system.getSystemName() == null || system.getSystemName().isBlank()) throw new IllegalArgumentException("请输入系统名称");
        system.setSystemName(system.getSystemName().trim());
        bizSystemMapper.lockOwner();
        if (nameExists(system.getSystemName(), system.getSystemType(), id)) throw new IllegalArgumentException("该系统名称已存在，请使用其他名称");
    }

    private static final java.util.concurrent.atomic.AtomicLong UPLOAD_STAMP = new java.util.concurrent.atomic.AtomicLong();
    private static long nextUploadStamp() {
        return UPLOAD_STAMP.updateAndGet(previous -> Math.max(System.currentTimeMillis(), previous + 1));
    }
    private static Path userUploadDirectory() {
        return UploadStorageUtil.getBaseDir().resolve("users")
                .resolve(Integer.toString(com.security.UserContext.ownerId())).resolve("uploads");
    }
    private static void validateUploadName(String name) {
        String normalized = name.replace('\\', '/');
        if (normalized.startsWith("/") || normalized.contains(":")
                || java.util.Arrays.asList(normalized.split("/")).contains("..")) {
            throw new IllegalArgumentException("文件名包含不安全的路径");
        }
    }
    private static BizSystem applyNewUploadResult(BizSystem system, String relativePath, String folderName, int count) {
        Path directory = userUploadDirectory().resolve(relativePath);
        if (Integer.valueOf(2).equals(system.getSystemType()) && CodeLanguageUtil.detectProfile(directory, 2).configFiles() != 1) {
            deleteDirectory(directory.toFile());
            throw new IllegalArgumentException("请上传唯一一份符合数据清单格式的 JSON 文件");
        }
        return applyUploadResult(system, UploadStorageUtil.toRelativePath(directory), folderName, count);
    }

    private static BizSystem applyUploadResult(BizSystem system, String relativePath, String folderName, int fileCount) {
        system.setCode(relativePath);
        system.setFolderName(folderName);
        system.setFileCount(fileCount);
        system.setAccessStatus(1);
        Path absolutePath = UploadStorageUtil.resolveAbsolutePath(relativePath);
        var profile = CodeLanguageUtil.detectProfile(absolutePath, system.getSystemType());
        system.setCodeLanguages(profile.languageText());
        system.setFileCount(profile.totalFiles());
        return system;
    }

}
