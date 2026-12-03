# 数据安全与密码应用安全自动化测评系统

本系统将《匹配规则.xlsx》中的四类测评规则完整入库。主检测使用 CrySL/Joern/API 语义分析，`regex-analyzer` 作为低危正则补充层查找可能被主引擎漏掉的经典问题。

## 四种测评规则

| 模块 | 编码 | 规则前缀 | 条数 | 说明 |
|------|------|----------|------|------|
| 国密应用 | GM | GM001–GM023 | 23 | SM2/SM3/SM4/SM9/ZUC |
| 常见算法模式 | CA | CA001–CA041 | 41 | AES/RSA/ECDSA/SHA 等 |
| 密钥管理 | KM | KM001–KM043 | 43 | 密钥来源、存储、硬编码 |
| 随机值与初始值 | RV | RV001–RV036 | 36 | 随机源、IV/Nonce、弱随机 |

参数含义、比较方式和判定结果见 Excel「参数说明」页，已同步到 `eval_rule_param_desc`。

## 1. 导入完整规则

在 MySQL 中执行：

```sql
source src/main/resources/sql/init_match_rule.sql
```

或用客户端打开该文件执行。脚本会重建：

- `eval_rule_module`：四个模块
- `eval_match_rule`：143 条完整规则
- `eval_rule_param_desc`：50 条参数说明

规则由 `scripts/gen_match_rule_sql.py` 从 `匹配规则.xlsx` 生成。Excel 更新后可重新生成：

```bash
python scripts/gen_match_rule_sql.py
```

## 2. 前端查看

登录后进入「标准规则库」：

1. 四个模块卡片可分别点击进入
2. 模块页按 ALLOW / CONDITIONAL / DENY 筛选
3. 「参数说明」页查看枚举、单位和判定方法

未执行 SQL 时，模块页会提示先导入脚本。

## 3. regex-analyzer 作为补充库调用

宿主系统依赖：

```
lib/crypto-analyzer-1.0.0-SNAPSHOT-jar-with-dependencies.jar
```

测评入口 `CryptoAnalyzerService.analyze()` 会执行 regex-analyzer，并将其全部告警固定为低危：

1. 从数据库加载启用中的匹配规则
2. 转换为 `MatchRuleDef` 注入 `AnalysisPipeline`
3. 由 `RuleBasedEvaluator` 按优先级测评

```java
AnalysisPipeline pipeline = AnalysisPipeline.builder()
        .reportFormat(ReportGenerator.Format.MARKDOWN)
        .matchRules(matchRulesFromDb)
        .importantRulesFirst(true)
        .build();
PipelineResult result = pipeline.run(codeDir);
```

更新库后重新打包并覆盖 `lib`：

```bash
cd regex-analyzer
mvn -DskipTests package
copy target\crypto-analyzer-1.0.0-SNAPSHOT-jar-with-dependencies.jar ..\lib\
```

## 4. 测评逻辑（基于规则，允许不完整）

重要规则优先（`priority` 越小越先）：

1. **DENY**：DES、3DES、RC4、MD5、SHA-1、AES-ECB、RSA-PKCS1v1.5 加密等，命中即 FAIL
2. **密钥管理**：疑似硬编码密钥/口令
3. **随机值**：`Math.random` / `rand` / 时间种子，以及固定 IV
4. **CONDITIONAL**：发现 CBC 等模式但无法静态核验 IV/完整性时记 UNKNOWN

判定结果：

| 结果 | 含义 |
|------|------|
| PASS | 所需事实均已提取且满足（当前静态实现较少给出） |
| FAIL | 明确不符合或命中 DENY |
| UNKNOWN | 无法静态确认，不能当作通过 |
| SKIP | 参数不适用或未发现候选 |

数据流、控制流、运行时唯一性等跨字段检查按参数说明可后续补全，当前版本不做完整证明。

## 5. 页面与接口

| 路径 | 说明 |
|------|------|
| `/standardRule` | 四个规则模块 |
| `/standardRule/module?code=GM` | 模块详情，code 为 GM/CA/KM/RV |
| `/standardRule/params` | 参数说明 |
| `/evalTask/api/run?taskId=` | 执行测评，结果写入报告和风险告警 |

## 6. 数据库

库名：`data_crypto_evaluate`。连接见 `src/main/resources/spring-mvc.xml`。

## 7. 执行耗时诊断

测评结果页和 Markdown 报告会展示分阶段耗时，后端日志同时记录整次测评的耗时明细：

- `totalEvaluationSeconds`：从任务校验到结果入库的总耗时；
- `engineTimings`：Python、C/C++、Java CrySL/SAST、Java 安全流各引擎的墙钟时间；
- `pythonTimings` / `cppTimings` / `javaSecurityFlowTimings`：源码发现、规则加载、导入过滤、
  Joern 构图、CPG 查询、协议语义和安全流阶段；
- `sastTimings`：Java 导入过滤、制品发现/自动构建、HeadlessJavaScanner 扫描和结果过滤；
- `slowestStage`：本次测评最慢的一级阶段。

### Java 纯源码的 CrySL/SAST 分析

Java SAST 按以下顺序准备分析制品：优先使用项目已有的 JAR；没有 JAR 时尝试 Maven 构建；仍无制品时，
只编译“导入段命中 CrySL 规则”的 Java 源文件，生成临时 `source-fallback.jar` 后交给原生 SAST 扫描。
逐文件隔离编译可避免一份使用过时 API 的源码阻断全部测评；未编译成功的文件会在结果消息和
`_source-fallback/javac.log` 中列出。可通过 `crypto.sast.sourceFallback.enabled`、
`crypto.sast.sourceFallback.timeoutSeconds` 和 `crypto.sast.javac` 调整该行为。

对于网页上传后被统一改名的单文件（例如文件名为 `test_java.java`，内部声明
`public class CryptoMisuseJava`），系统会在临时分析目录按公开类型名重建编译副本；同时会把
JJWT 0.9 的 `parseClaimsJwt/parseClaimsJws` 调用适配为 JJWT 0.13 的等价分析调用。该处理不修改
用户源码，并保留不安全语义，使未验证 JWT 仍由 CrySL 的 `FORBIDDEN`/谓词规则检出。

### Joern 大项目保护

Python、C/C++ 与 Java 查询均对缺失所属方法的 CPG 节点做空值保护。Java 大项目使用固定堆内存、
`no-delombok` 和安全流专用事实导出，避免 Lombok 并发 JVM 耗尽 Windows 页面文件。规则文件归属
按文件缓存，避免调用数乘以源码数的重复路径比较。方法数超过
`crypto.joern.ddg.max.methods` 时，系统仍完整导出 AST/CFG/调用图并将 DDG 标记为
`DDG_PARTIAL`；这类结果状态为完成，但消息会明确说明数据流降级，不会伪装成完整 DDG。
可通过 `crypto.joern.query.xmx`、`crypto.joern.java.parse.xmx` 和
`crypto.joern.ddg.max.methods` 调整内存与阈值。

判断原则：若 `joernParseSeconds` 较大，应优先减少进入 CPG 的文件并检查头文件/依赖解析；
若 `joernQuerySeconds` 较大，应缩小导出的调用和 DDG 范围；若协议或安全流阶段较大，
再优化规则匹配、跨过程状态传播和路径搜索。不要通过缩短超时掩盖性能问题。
