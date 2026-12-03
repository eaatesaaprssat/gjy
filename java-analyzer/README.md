# Java Joern 数据保护与身份鉴别分析器

Java密码API与经典安全协议规则由`java-analyzer/sast`中的HeadlessJavaScanner/Soot执行；
本目录的Joern分析器用于数据存储、传输路径与身份建立控制流，两者分别输出证据。

执行流程：

1. 读取Java `import`/静态`import`；
2. 与 `rules/data_protection`、`rules/authentication` 中的扩展CrySL规则匹配；
3. 未命中规则的文件不进入Joern；
4. 使用 `joern-parse --language JAVASRC` 生成AST、CFG、调用图和DDG；
5. 数据保护规则从敏感来源追踪到数据库、文件、缓存、日志和网络出口，检查路径中是否存在加密、口令哈希、MAC、签名或TLS；
6. 身份鉴别规则检查密码、JWT、证书、OTP验证是否发生在Session、Token或安全上下文建立之前，并计算认证强度。

结果中的 `dataFlow` 是CPG节点证据。`HIGH-CPG-DATAFLOW` 表示DDG已证明来源到出口；
`MEDIUM-SENSITIVE-NAME` 表示仅依据敏感字段名称形成候选，需要结合业务数据分类复核。

经典安全问题规则包括：

- `sast/rules/security/Jwt*.crysl`：JJWT 0.13验签构建、签名解析顺序和禁用的未签名解析；
- `sast/rules/security/Auth0*.crysl`：Auth0 `JWT.decode`、`Algorithm.none`、弱HMAC密钥及`require/build/verify`状态机；

大项目构图使用 `javasrc2cpg --delombok-mode no-delombok`，避免多模块项目并发启动大量
Delombok JVM。安全流查询只导出实际消费的调用、CFG、调用图与可用 DDG；当 Joern 的全局
DDG 在超大/不完整类型图上无法安全生成时，保留其他图并报告 `DDG_PARTIAL`。
- `sast/rules/security/Nimbus*.crysl`：Nimbus仅解析不验签、读取Claims前未调用`verify`；
- `sast/rules/security/SSLContext.crysl`：`SSLContext`最低TLS 1.2版本约束；
- `sast/rules/security/FTPClient.crysl`、`TelnetClient.crysl`：禁止经典明文客户端API。

以上规则均为原生`.crysl`，由HeadlessJavaScanner/Soot执行；Java不再使用`.crysl.json`正则扩展。
