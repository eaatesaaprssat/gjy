# SAST Runtime

此目录是密码测评系统调用 CrySL/Soot 所需的独立运行时，不要把 `bin` 中的扫描器 JAR 放进 `system/lib`。

目录内容：

- `bin`：HeadlessJavaScanner 5.0.2 可执行 Fat JAR。
- `rules/sast`：Crypto-API-Rules 原生规则，包括 JCA 51 条、Bouncy Castle 36 条、Bouncy Castle-JCA 50 条、Tink 25 条，共 162 条。
- `rules/commercial`：20 条 Bouncy Castle/Hutool 商用密码 CrySL 规则。
- `rules/security`：12条完全由HeadlessJavaScanner解析执行的原生CrySL规则，覆盖JJWT、Auth0、Nimbus、TLS、FTP和Telnet。
- `lib/security`：上述规则的API/实现依赖，包括JJWT 0.13、Auth0 java-jwt 4.6、Nimbus JOSE JWT 10.4和Commons Net 3.12。
- `lib`：其他规则解析和待测程序分析所需的 Bouncy Castle 1.85、Hutool 5.8.48、Tink 1.23.0、Servlet API 等 JAR。

所有Java安全API规则现在都走同一条`HeadlessJavaScanner -> Soot -> CrySL -> CSV`链路，不再加载
`*.crysl.json`或对Java源码执行安全问题正则扫描。原生四套通用密码规则仍保留为独立子目录，
因为它们包含针对相同Java类的不同规则，平铺会发生SPEC冲突；安全规则统一位于`rules/security`。

本目录现位于`java-analyzer/sast`。系统默认从该位置发现运行时；若部署位置改变，在Tomcat或IDEA VM options中设置：

```text
-Dcrypto.sast.runtime.dir=绝对路径/java-analyzer/sast
```

本目录中的扫描器通过独立 Java 进程运行；需要 JDK 17 或更高版本。可用以下参数指定：

```text
-Dcrypto.sast.java=D:/jdk/bin/java.exe
```
