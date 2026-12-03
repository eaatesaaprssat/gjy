package com.service;

import com.entity.BizSystem;
import com.entity.EvalTask;
import com.mapper.BizSystemMapper;
import com.util.CodeLanguageUtil;
import com.util.VoidReturnNormalizer;
import java.nio.file.*;
import java.lang.reflect.*;
import java.io.*;
import org.springframework.web.multipart.MultipartFile;

/** Standalone integration checks; run with the packaged application classpath. */
public class SystemWorkflowTest {
    static void check(boolean condition, String text) { if (!condition) throw new AssertionError(text); }
    public static void main(String[] args) throws Exception {
        var account = new com.entity.SysUser(); account.setId(4); account.setRoleType(4);
        com.security.UserContext.set(account);
        Path work=Path.of(args[0]); Files.createDirectories(work);
        System.setProperty("upload.base.dir", work.resolve("uploads").toString());
        Path fixture=Files.createTempDirectory(work,"profile-");
        for(String name:new String[]{"App.java","app.py","app.c","app.yml","db.sql","local.sqlite","people.csv","photo.png","no-extension"}) Files.writeString(fixture.resolve(name),"sample");
        Path generated=fixture.resolve(".crypto-sast-reports/previous-run/Normalized.java");
        Files.createDirectories(generated.getParent());
        Files.writeString(generated,"class Normalized { String password=\"secret\"; }");
        var app=CodeLanguageUtil.detectProfile(fixture,1);
        check(app.javaFiles()==1 && app.pythonFiles()==1 && app.cppFiles()==1 && app.configFiles()==0,"business scope");
        var config=CodeLanguageUtil.detectProfile(fixture,2);
        check(config.configFiles()==1 && !config.hasJava(),"configuration scope");
        var storage=CodeLanguageUtil.detectProfile(fixture,3);
        check(!storage.hasSupportedSource(),"retired storage type has no analysis route");
        var regexScan=new CryptoAnalyzerService().analyze(fixture,java.util.List.of("java"));
        check(regexScan.getScanResult().getTotalFileCount()==1,"prior SAST analysis copies excluded from regex scan");
        String broken="class Broken { void encrypt(byte[] data) { try { return data; } catch(Exception e) { return data; } } }";
        String fixed=VoidReturnNormalizer.normalize(broken);
        check(fixed.contains("byte[] encrypt"),"void return correction");
        Path sourceFile=fixture.resolve("Broken.java"); Files.writeString(sourceFile,fixed);
        check(javax.tools.ToolProvider.getSystemJavaCompiler().run(null,null,null,"-d",fixture.toString(),sourceFile.toString())==0,"corrected source compiles");
        String lambda="class Lambda { void run(byte[] data) { java.util.function.Supplier<byte[]> s=()->{return data;}; } }";
        check(VoidReturnNormalizer.normalize(lambda).equals(lambda),"lambda is not outer return");
        String mixed="class Mixed { void run(byte[] data, boolean flag) { if(flag) return; return data; } }";
        check(VoidReturnNormalizer.normalize(mixed).equals(mixed),"ambiguous return remains unchanged");
        String fieldSource="class FieldCase { static byte[] data=new byte[4]; void sample() { if(System.nanoTime()>0) return data; } }";
        Path fieldFile=fixture.resolve("FieldCase.java");Files.writeString(fieldFile,VoidReturnNormalizer.normalize(fieldSource));
        check(javax.tools.ToolProvider.getSystemJavaCompiler().run(null,null,null,"-d",fixture.toString(),fieldFile.toString())==0,"screenshot field return and fallthrough compiles");
        var task=new EvalTask();task.setSysType(2);check(task.getBizSystem().getSystemType()==2,"joined type mapping");
        BizSystem[] captured={null};
        var mapper=(BizSystemMapper)Proxy.newProxyInstance(SystemWorkflowTest.class.getClassLoader(),new Class[]{BizSystemMapper.class},(proxy,method,values)->{
            if(method.getName().equals("insertSystem")){captured[0]=(BizSystem)values[0];return 1;}return null;
        });
        var service=new BizSystemService();var field=BizSystemService.class.getDeclaredField("bizSystemMapper");field.setAccessible(true);field.set(service,mapper);
        var retired=new BizSystem();retired.setSystemType(3);
        try {
            service.addSystem(retired,null);
            throw new AssertionError("retired system type accepted");
        } catch(IllegalArgumentException expected) {
            check(captured[0]==null,"invalid type rejected before persistence");
        }
        var system=new BizSystem();system.setSystemType(2);
        MultipartFile single=new MultipartFile(){
            byte[] data="{\"name\":\"idCardNumber\",\"kind\":\"data\"}".getBytes(java.nio.charset.StandardCharsets.UTF_8);
            public String getName(){return "codeFiles";} public String getOriginalFilename(){return "sample.json";} public String getContentType(){return "application/json";}
            public boolean isEmpty(){return false;} public long getSize(){return data.length;} public byte[] getBytes(){return data;} public InputStream getInputStream(){return new ByteArrayInputStream(data);}
            public void transferTo(File dest)throws IOException{Files.write(dest.toPath(),data);}
        };
        check(service.addSystem(system,new MultipartFile[]{single})==1,"single configuration upload");
        check(captured[0].getCodeLanguages().equals("配置"),"uploaded configuration classified");
        var legacy=new BizSystem();legacy.setId(91);legacy.setSystemType(1);legacy.setAccessStatus(1);
        legacy.setCode("#include <openssl/des.h>\nint main() { return 0; }");
        var missing=new BizSystem();missing.setSystemType(1);missing.setCode("missing-folder");
        var valid=new BizSystem();valid.setSystemType(1);valid.setCode(fixture.toAbsolutePath().toString());
        var historicalMapper=(BizSystemMapper)Proxy.newProxyInstance(SystemWorkflowTest.class.getClassLoader(),
                new Class[]{BizSystemMapper.class},(proxy,method,values)->switch(method.getName()) {
                    case "selectAllSystem" -> java.util.List.of(legacy,missing,valid);
                    case "selectSystemById", "lockSystem" -> legacy;
                    case "countRunningTasks","deleteSystemAlarms","deleteSystemReports","deleteSystemTasks" -> 0;
                    case "updateSystem","deleteSystem" -> 1;
                    default -> null;
                });
        var historicalService=new BizSystemService();field.set(historicalService,historicalMapper);
        var listed=historicalService.getAllSystem();
        check(listed.size()==3 && listed.get(0).getCodeLanguages().contains("重新上传"),"legacy source does not break list");
        check(listed.get(1).getCodeLanguages().contains("目录不可用") && listed.get(2).getCodeLanguages().contains("Java"),"missing and valid folders remain distinguishable");
        var metadataEdit=new BizSystem();metadataEdit.setId(91);metadataEdit.setSystemType(1);
        check(historicalService.editSystem(metadataEdit,null,1)==1,"legacy record metadata edit");
        check(metadataEdit.getCode().equals(legacy.getCode()),"legacy content preserved");
        var replacement=new BizSystem();replacement.setId(91);replacement.setSystemType(2);
        check(historicalService.editSystem(replacement,new MultipartFile[]{single},1)==1,"replace legacy source with uploaded file");
        org.springframework.transaction.support.TransactionSynchronizationManager.initSynchronization();
        try {
            check(historicalService.deleteSystem(91)==1,"invalid old path does not block deletion");
            org.springframework.transaction.support.TransactionSynchronizationManager.getSynchronizations().forEach(sync -> sync.afterCommit());
        } finally {
            org.springframework.transaction.support.TransactionSynchronizationManager.clearSynchronization();
        }
        try {
            com.util.UploadStorageUtil.resolveAbsolutePath(legacy.getCode());
            throw new AssertionError("source contents accepted as path");
        } catch(IllegalArgumentException expected) {
            check(!expected.getMessage().contains("#include"),"path error does not expose source");
        }
        var result=new CommercialCryptoSastResult(CommercialCryptoSastResult.Status.SUCCESS,"",java.util.List.of(),java.util.List.of(),java.util.List.of());
        result.setAnalysisCopyAdapted(true);check(!result.isComplete(),"adapted analysis cannot certify original");
        var adaptedFinding=new CommercialCryptoSastResult.Finding("ConstraintError","javax.crypto.Cipher",
                "Broken","encrypt","Cipher.getInstance(\"AES/ECB/PKCS5Padding\")",1,"unsafe mode","JCA",false);
        var adaptedResult=new CommercialCryptoSastResult(CommercialCryptoSastResult.Status.SUCCESS,"analysis copy",
                java.util.List.of(adaptedFinding),java.util.List.of(),java.util.List.of());
        adaptedResult.setAnalysisCopyAdapted(true);
        check(new CommercialCryptoSastService().toRiskAlarms(adaptedResult,1,1).size()==1,
                "findings from adapted source remain visible while completeness stays false");
        if(args.length>1) {
            Path original=Path.of(args[1]);String originalText=Files.readString(original);
            Path sample=work.resolve("real-fixture");Files.createDirectories(sample);
            Path copied=sample.resolve("test_j.java");Files.writeString(copied,originalText);
            var cp=CommercialCryptoSastService.class.getDeclaredMethod("defaultDependencyClasspath",Path.class);cp.setAccessible(true);
            String dependencies=(String)cp.invoke(null,Path.of("java-analyzer/sast").toAbsolutePath());
            var fallback=CommercialCryptoSastService.class.getDeclaredMethod("compileSourceArtifact",Path.class,java.util.List.class,String.class,Path.class,Path.class);fallback.setAccessible(true);
            Object build=fallback.invoke(new CommercialCryptoSastService(),sample.toAbsolutePath(),java.util.List.of(copied.toAbsolutePath()),dependencies,sample.resolve("analysis").toAbsolutePath(),sample.resolve("sample.jar").toAbsolutePath());
            var success=build.getClass().getDeclaredMethod("success");success.setAccessible(true);
            var message=build.getClass().getDeclaredMethod("message");message.setAccessible(true);
            check((boolean)success.invoke(build),"actual uploaded sample compilation: "+message.invoke(build));
            check(Files.readString(original).equals(originalText),"original upload unchanged");
            System.out.println("PASS: actual screenshot sample fallback: "+message.invoke(build));
        }
        System.out.println("PASS: typed routing, normal upload, task association, source correction and analysis boundary");
    }
}
