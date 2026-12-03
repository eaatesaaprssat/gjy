package com.service;

import com.entity.BizSystem;
import com.mapper.BizSystemMapper;
import com.util.UploadStorageUtil;
import java.io.*;
import java.lang.reflect.Proxy;
import java.nio.file.*;
import java.util.List;
import java.util.zip.*;
import org.springframework.web.multipart.MultipartFile;

/** Regression checks using real filesystem uploads and an in-memory mapper. */
public class ConfigUploadWorkflowTest {
    static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }

    static MultipartFile upload(String name, byte[] bytes) {
        return new MultipartFile() {
            public String getName() { return "codeFiles"; }
            public String getOriginalFilename() { return name; }
            public String getContentType() { return "application/octet-stream"; }
            public boolean isEmpty() { return bytes.length == 0; }
            public long getSize() { return bytes.length; }
            public byte[] getBytes() { return bytes; }
            public InputStream getInputStream() { return new ByteArrayInputStream(bytes); }
            public void transferTo(File destination) throws IOException { Files.write(destination.toPath(), bytes); }
        };
    }

    static MultipartFile upload(String name) { return upload(name, "[]".getBytes()); }
    static BizSystem config() { var system = new BizSystem(); system.setSystemName("上传校验"); system.setId(8); system.setSystemType(2); return system; }

    public static void main(String[] args) throws Exception {
        var account = new com.entity.SysUser(); account.setId(4); account.setRoleType(4);
        com.security.UserContext.set(account);
        System.setProperty("upload.base.dir", Path.of(args[0]).toAbsolutePath().toString());
        BizSystem[] stored = {null};
        var mapper = (BizSystemMapper) Proxy.newProxyInstance(ConfigUploadWorkflowTest.class.getClassLoader(),
                new Class[]{BizSystemMapper.class}, (proxy, method, values) -> switch (method.getName()) {
                    case "insertSystem", "updateSystem" -> { stored[0] = (BizSystem) values[0]; yield 1; }
                    case "lockOwner" -> 1;
                    case "countSameName", "countRunningTasks" -> 0;
                    case "selectSystemById", "lockSystem" -> stored[0];
                    case "selectAllSystem" -> List.of(stored[0]);
                    default -> null;
                });
        var service = new BizSystemService();
        var field = BizSystemService.class.getDeclaredField("bizSystemMapper");
        field.setAccessible(true); field.set(service, mapper);

        service.addSystem(config(), new MultipartFile[]{upload("catalog.json")});
        check(stored[0].getFileCount() == 1, "single JSON counts as one configuration");
        check(Files.exists(UploadStorageUtil.resolveAbsolutePath(stored[0].getCode()).resolve("catalog.json")), "single JSON saved");

        MultipartFile[] mixed = {upload("test_code/catalog.JSON"), upload("test_code/App.java"),
                upload("test_code/notes.txt"), upload("test_code/photo.png"), upload("test_code/target/generated.json")};
        service.addSystem(config(), mixed);
        check(stored[0].getFileCount() == 1, "mixed folder counts only configuration, excluding generated files");
        check(stored[0].getCodeLanguages().equals("配置"), "mixed folder classified only as configuration");
        stored[0].setFileCount(4);
        check(service.getAllSystem().get(0).getFileCount() == 1, "historical count corrected when listing");

        service.editSystem(config(), new MultipartFile[]{upload("replacement/catalog.JSON"), upload("replacement/main.py")}, 1);
        check(stored[0].getFileCount() == 1, "edit folder counts only configuration");
        var metadata = config();
        stored[0].setFileCount(4);
        service.editSystem(metadata, null, 1);
        check(stored[0].getFileCount() == 1, "metadata-only edit corrects configuration count");

        var bytes = new ByteArrayOutputStream();
        try (var zip = new ZipOutputStream(bytes)) {
            for (String name : new String[]{"archive/catalog.json", "archive/Main.java", "archive/readme.txt", "archive/photo.png"}) {
                zip.putNextEntry(new ZipEntry(name)); zip.write("[]".getBytes()); zip.closeEntry();
            }
        }
        service.addSystem(config(), new MultipartFile[]{upload("archive.zip", bytes.toByteArray())});
        check(stored[0].getFileCount() == 1, "ZIP counts only recognized configuration");
        service.editSystem(config(), new MultipartFile[]{upload("catalog.json")}, 1);
        check(stored[0].getFileCount() == 1, "edit supports standalone JSON");
        var source = config();
        source.setSystemType(1);
        service.addSystem(source, new MultipartFile[]{upload("project/App.java"), upload("project/readme.md")});
        check(source.getFileCount()==1 && !service.hasCatalog(source), "only source files count before catalog upload");
        var originalPath = UploadStorageUtil.resolveAbsolutePath(source.getCode());
        var editSource = new BizSystem(); editSource.setId(source.getId()); editSource.setSystemName(source.getSystemName()); editSource.setSystemType(1);
        service.editSystem(editSource, new MultipartFile[]{upload("extra.py","print(1)".getBytes())},1);
        check("project".equals(editSource.getFolderName()), "single file append preserves folder name");
        var appended = UploadStorageUtil.resolveAbsolutePath(editSource.getCode());
        check(Files.exists(appended.resolve("App.java")) && Files.exists(appended.resolve("extra.py")), "append preserves old source and adds new file");
        check(Files.exists(originalPath.resolve("App.java")), "original source retained");
        var named = new BizSystem(); named.setId(source.getId()); named.setSystemName(source.getSystemName()); named.setSystemType(1);
        service.editSystem(named,new MultipartFile[]{upload("new_project/third.c","int x;".getBytes()),upload("new_project/extra.h","int y;".getBytes())},1);
        check("new_project".equals(named.getFolderName()),"folder append uses uploaded folder name");
        named.setFolderName("上传文件");
        check("new_project".equals(service.getAllSystem().get(0).getFolderName()),"historical generic name restored from stored directory");
        var conflict = new BizSystem(); conflict.setId(source.getId()); conflict.setSystemName(source.getSystemName()); conflict.setSystemType(1);
        try {
            service.editSystem(conflict,new MultipartFile[]{upload("App.java","different".getBytes())},1);
            throw new AssertionError("conflict accepted");
        } catch (IllegalArgumentException expected) {
            check(Files.exists(appended.resolve("extra.py")), "failed append preserves previous files");
        }
        for (String invalid : List.of("settings.yaml","invalid.json")) {
            try {
                service.addSystem(config(), new MultipartFile[]{upload(invalid,"{}".getBytes())});
                throw new AssertionError("invalid catalog accepted");
            } catch (IllegalArgumentException expected) { check(expected.getMessage().contains("JSON"),"schema error"); }
        }
        service.addSystem(source, new MultipartFile[]{upload("init.SQL","GRANT DELETE ON records TO PUBLIC;".getBytes())});
        var root = UploadStorageUtil.resolveAbsolutePath(source.getCode());
        check(source.getFileCount()==1 && source.getCodeLanguages().equals("SQL"), "SQL-only upload routed");
        var sql = SqlAccessAnalysis.analyze(root);
        check(sql.files()==1 && sql.findings().get(0).alarm(1,2).getRiskLocation().equals("init.SQL:1"),"SQL report location");
        System.out.println("PASS: single JSON, mixed folder, ZIP, edits and historical configuration counts");
    }
}
