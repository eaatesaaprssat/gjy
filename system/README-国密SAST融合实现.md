# 国密 CrySL/SAST 与测评系统融合说明

## 1. 已实现的目标

用户在“测评任务”页面点击“执行测评”后，系统在同一次请求中执行多条互补的静态分析链路：

1. `regex-analyzer`：对 Java、C/C++、Python 与配置源码执行不依赖 import 的正则补充检测，全部结果按低危处理。
2. `HeadlessJavaScanner + CrySL`：分析编译后的 Java JAR。原生 SAST 部分执行 JCA、Bouncy Castle、Bouncy Castle-JCA、Tink 共 162 条规则；国密部分执行 20 条 Bouncy Castle/Hutool SM2、SM3、SM4、ZUC 规则。SM9 尚无对应的 Bouncy Castle/Hutool CrySL 类规则，因此不在本次 SAST 字节码覆盖范围内。
3. Python、C/C++ 与 Java 安全流分析器：基于 Joern CPG 执行协议语义、数据保护和身份鉴别检查。

两类问题最终统一转换成 `risk_alarm`，合并后的 Markdown 报告写入 `eval_report`，页面弹窗会显示 SAST 状态、分析制品数和 CrySL 违规数，报告详情页展示全部结果。

国密 SAST 报告按 `SM2 / SM3 / SM4 / ZUC / 通用国密参数` 分组。每个算法先汇总问题数量和问题类型，再逐条给出代码位置、所在方法、违规对象、涉及参数、实际检测值、CrySL 要求值、报错原因、安全影响、整改建议、Soot 中间语句和扫描器原始证据。例如会把 `newarray (byte)[8]` 解释为“密钥/IV 实际为 8 字节（64 位）”，并把 `length[key] >= 16` 解释为“密钥至少 16 字节（128 位）”。`KeyParameter`、`ParametersWithIV` 等共用类会结合方法、语句和错误上下文判断算法；证据不足时归入“通用国密参数”，不会强行误分类。

## 2. 是否使用 JAR

使用两个不同用途的 JAR：

- `system/lib/crypto-analyzer-1.0.0-SNAPSHOT-jar-with-dependencies.jar`：作为 Web 项目的 Java 类库直接调用，负责原有源码分析。
- `CryptoAnalysis/apps/HeadlessJavaScanner-5.0.2-SNAPSHOT-jar-with-dependencies.jar`：作为独立 Java 进程调用，负责 CrySL/Soot 字节码分析。

SAST 扫描器没有直接加入 `system/pom.xml`。这是有意的隔离设计：Soot、Boomerang、CrySL 分析器及其日志依赖较多，若直接放入 Web 应用类路径，容易与 Spring、SLF4J/Logback 版本冲突。系统使用 `ProcessBuilder(List<String>)` 传递参数，不拼接 shell 命令，路径中包含空格和 `&` 也能安全执行。

## 3. 技术路线

```text
执行测评按钮
  -> POST /evalTask/api/run?taskId=...
  -> EvalTaskService.runEvaluate()
       |-> CryptoAnalyzerService.analyze(源码目录)  // regex-analyzer低危补充
       |-> CommercialCryptoSastService.analyze(源码目录, taskId)
             |-> 查找 target/*.jar 或 build/libs/*.jar
             |-> 没有 JAR 且存在 pom.xml：mvn -DskipTests package
             |-> 独立进程启动 HeadlessJavaScanner
             |-> 加载 ChineseCommercialCryptography/*.crysl
             |-> 输出 TXT + CSV + SARIF
             |-> 解析 CSV 为结构化 Finding
       |-> 两类 Finding 转换为 RiskAlarm、去重
       |-> 合并 Markdown 报告并写入 eval_report
       |-> 风险写入 risk_alarm
  -> 页面显示统计并跳转报告详情
```

CrySL 错误到系统风险等级的映射：

| CrySL 错误 | 系统等级 | 含义 |
|---|---|---|
| `ForbiddenMethodError` | 高危 | 使用规则明确禁止的方法 |
| `ConstraintError` | 高危 | 密钥、IV 等参数不满足国密约束 |
| `RequiredPredicateError` | 高危 | 密钥/参数未由合规操作产生 |
| `TypestateError` | 中危 | API 调用顺序不符合状态机 |
| `IncompleteOperationError` | 中危 | 密码对象生命周期未完成 |

所有 SAST 告警的 `risk_type` 为 `1`（国密应用），描述中包含 CrySL 错误类型、违规规则/API、类名和源码行号。

## 4. 修改的文件

- `system/src/main/java/com/service/CommercialCryptoSastService.java`：扫描器进程、自动构建、制品发现、CSV 解析、报告生成与风险映射。
- `system/src/main/java/com/service/CommercialCryptoSastResult.java`：SAST 状态、制品、报告目录与 Finding 数据模型。
- `system/src/main/java/com/service/EvalTaskService.java`：编排两个分析引擎，合并风险与报告。
- `system/src/main/java/com/controller/EvalTaskController.java`：执行接口改为 POST，并返回 SAST 统计与“不完整测评”提示。
- `system/web/WEB-INF/view/evalTask.jsp`：按钮执行状态、SAST 统计展示。
- `system/web/WEB-INF/view/evalReportDetail.jsp`：合并报告标题和“部分完成”结论。

## 5. 随系统交付的 SAST 运行时

Java分析器目录已经包含：

```text
java-analyzer/sast/
├─ bin/HeadlessJavaScanner-5.0.2-SNAPSHOT-jar-with-dependencies.jar
├─ rules/
│  ├─ sast/
│  │  ├─ JavaCryptographicArchitecture/  （51 条）
│  │  ├─ BouncyCastle/                   （36 条）
│  │  ├─ BouncyCastle-JCA/               （50 条）
│  │  └─ Tink/                           （25 条）
│  ├─ commercial/                        （20 条国密规则）
│  └─ security/                          （12条JWT/TLS/经典协议原生CrySL规则）
├─ lib/bcprov-jdk18on-1.85.jar
├─ lib/hutool-crypto-5.8.48.jar
├─ lib/hutool-core-5.8.48.jar
├─ lib/sast/javax.servlet-api-4.0.1.jar
├─ lib/security/                         （JJWT/Auth0/Nimbus/Commons Net）
└─ lib/tink/*.jar
```

系统会从`${user.dir}/java-analyzer/sast`、`${user.dir}/../java-analyzer/sast`和当前开发项目的
`E:/ideal/project/crypto/java-analyzer/sast`定位运行时，因此在IDEA中以`system`为工作目录启动时不需要额外配置。
部署到其他机器时，推荐设置一个总目录参数：

```text
-Dcrypto.sast.runtime.dir=D:/your-deployment/java-analyzer/sast
```

## 6. 默认配置

本机默认使用：

```text
扫描器：D:\Data security & crypto appliance security analysis system\graduation project\api misuse\crysl\cognicrypt_sast\CryptoAnalysis\apps\HeadlessJavaScanner-5.0.2-SNAPSHOT-jar-with-dependencies.jar
规则：  D:\Data security & crypto appliance security analysis system\graduation project\api misuse\crysl\cognicrypt_sast\Crypto-API-Rules-master\ChineseCommercialCryptography\src
Java：  D:\jdk\bin\java.exe
```

规则解析还需要 Bouncy Castle 1.85、Hutool Crypto/Core 5.8.48。默认从当前用户的 Maven 本地仓库 `.m2/repository` 读取。

原 D 盘开发目录现在只作为兼容回退路径。所有设置均可通过 Tomcat/IDEA 的 JVM 参数覆盖：

```text
-Dcrypto.sast.enabled=true
-Dcrypto.sast.native.enabled=true
-Dcrypto.sast.runtime.dir=E:/ideal/project/crypto/java-analyzer/sast
-Dcrypto.sast.scanner.jar=D:/tools/CryptoAnalysis/apps/HeadlessJavaScanner-5.0.2-SNAPSHOT-jar-with-dependencies.jar
-Dcrypto.sast.rules.dir=D:/tools/Crypto-API-Rules/ChineseCommercialCryptography/src
-Dcrypto.sast.rules.sast.dir=D:/tools/java-analyzer/sast/rules/sast
-Dcrypto.sast.rules.commercial.dir=D:/tools/java-analyzer/sast/rules/commercial
-Dcrypto.sast.java=D:/jdk/bin/java.exe
-Dcrypto.sast.maven=mvn.cmd
-Dcrypto.sast.classpath=D:/deps/bcprov.jar;D:/deps/hutool-crypto.jar;D:/deps/hutool-core.jar
-Dcrypto.sast.report.dir=D:/crypto-sast-reports
-Dcrypto.sast.autoBuild=true
-Dcrypto.sast.analysis.timeoutMillis=30000
-Dcrypto.sast.process.timeoutSeconds=300
-Dcrypto.sast.build.timeoutSeconds=300
```

`crypto.sast.native.enabled`控制JCA、Bouncy Castle和Tink通用规则；`rules/security`中的JWT/TLS/协议
原生CrySL规则始终随SAST执行。若只希望执行国密与安全协议规则，可以设置为：

```text
-Dcrypto.sast.native.enabled=false
```

也可使用同名大写环境变量，例如 `CRYPTO_SAST_SCANNER_JAR`、`CRYPTO_SAST_RULES_DIR`、`CRYPTO_SAST_JAVA`。

## 7. 待测项目要求和中间结果

CrySL/Soot 分析的是 Java 字节码，不是 `.java` 文本。上传 ZIP 后应满足至少一种情况：

1. ZIP 中已有 `target/*.jar`；
2. ZIP 根目录有 `pom.xml`，Web 服务所在机器可以执行 Maven，系统会自动运行 `mvn -DskipTests package`；
3. Gradle 项目请先在本地构建，并把 `build/libs/*.jar` 一并放入 ZIP。

中间结果默认保存在待测项目目录：

```text
.crypto-sast-reports/task-<任务ID>-<时间>/
  01-<制品名>/
    CryptoAnalysis-Report.txt
    CryptoAnalysis-Report.csv
    CryptoAnalysis-Report.sarif.json
    scanner-process.log
```

若触发 Maven 自动构建，构建日志为待测项目根目录的 `.crypto-sast-maven-build.log`。可以用 `-Dcrypto.sast.report.dir=...` 把 SAST 报告统一保存到其他目录。

## 8. 运行步骤

### 8.1 检查工具

```cmd
D:\jdk\bin\java.exe -version
mvn -version
```

扫描器需要 JDK 17 或更高版本。普通 `java` 若仍指向 Java 8 不影响本配置，因为系统默认显式调用 `D:\jdk\bin\java.exe`。

### 8.2 构建系统

```cmd
cd /d E:\ideal\project\crypto\system
mvn clean package -DskipTests
```

成功后生成 `target/test1-1.0-SNAPSHOT.war`。在 IDEA 中重新加载 Maven 项目并使用 JDK 17+、Tomcat 11 部署。

### 8.3 页面操作

1. 在“业务系统管理”上传待测 Java Maven 项目 ZIP。
2. 新建测评任务并关联该业务系统。
3. 点击“执行测评”，按钮会显示“测评执行中”。
4. 弹窗查看源码扫描、原生 SAST 规则、国密规则三组统计。
5. 点击“查看测评报告”，确认报告包含“原生 SAST 规则检测”和“国密规则检测”。

一次测评会先解析每个 Java 文件的 `import`/静态 `import`，与各 `.crysl` 文件的
`SPEC` 精确关联。安全状态机还会在同一库内展开谓词依赖闭包，例如导入`Jwts`后同时装载
`JwtParserBuilder`和`JwtParser`规则。没有命中 SPEC 的 Java 文件不参与结果判定；每套规则只把项目实际导入及其
依赖的CrySL文件复制到临时规则目录后执行，最终结果还会按“业务类 + 允许的 SPEC”二次过滤。
因此不会再无条件运行 JCA、Bouncy Castle、Bouncy Castle-JCA、Tink 和国密规则的全部内容。
最终报告的第一部分是原生 SAST 规则检测，第二部分是按 SM2/SM3/SM4/ZUC 分类的国密检测。

## 9. 状态和故障含义

- `完成`：至少一个 JAR 已被 SAST 成功分析；0 条违规才表示该规则集未发现问题。
- `跳过（测评不完整）`：通常是没有 JAR，且自动 Maven 构建不可用或失败。
- `失败（测评不完整）`：扫描器 JAR、规则目录、JDK 或扫描过程异常。

后两种状态下，报告结论是“部分完成”，系统不会把“没有 SAST 结果”误判为“合规”。具体原因和日志路径会显示在弹窗及报告中。
