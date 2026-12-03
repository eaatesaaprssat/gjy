+# Java原生CrySL安全规则

本目录是Java JWT、TLS和经典明文协议的唯一安全API规则层。文件均为标准`.crysl`，直接交给
`HeadlessJavaScanner 5.0.2 -> Soot -> CrySL`执行，不经过JSON规则、源码正则或第二套SAST解释器。

## 导入筛选与依赖闭包

系统先读取Java源码的`import`和静态`import`。没有导入任何`SPEC`所属库的文件不进入结果判定；
命中后只选择该库的规则及其跨对象谓词依赖。例如`io.jsonwebtoken.Jwts`会展开到
`JwtParserBuilder`和`JwtParser`，从而让`generatedVerifiedJwtParser`在对象之间传播。

## 已实现规则

- JJWT 0.13：禁止`unsecured`、无签名Claims/Content解析和旧字符串/字节签名密钥接口；只接受签名或加密JWT解析。
- Auth0 java-jwt 4.6：禁止`JWT.decode`和`Algorithm.none`；限制HMAC密钥来源/长度；建模`require -> build -> verify`。
- Nimbus JOSE JWT 10.4：`SignedJWT.parse -> verify -> getJWTClaimsSet`；禁止无法建立具体签名验证状态的通用`JWTParser.parse`。
- TLS：`SSLContext.getInstance`仅允许TLS 1.2/1.3。
- 明文协议：禁止实例化Commons Net的`FTPClient`和`TelnetClient`，应迁移至SFTP/FTPS和SSH。

## 运行依赖

对应JAR位于`../../lib/security`：JJWT API/Impl 0.13.0、Auth0 java-jwt 4.6.2、
Nimbus JOSE JWT 10.4.2、Commons Net 3.12.0。JJWT 0.9与0.13具有相同类名但不兼容的方法签名，
因此运行时仅保留0.13，避免Soot解析到错误版本。

## 能力边界

标准CrySL擅长对象状态机、禁用方法、参数常量约束和谓词传播，但不能直接读取`URL`字符串前缀、
LDAP环境Hashtable中的地址，也不能证明任意自定义`HostnameVerifier`/`TrustManager`方法体是否“信任全部”。这些问题继续由
Java Joern数据流/控制流规则和部署配置核验补充，报告中不会把它们冒充为CrySL告警。

回归样例位于`security-flow/tests/fixtures/java/JavaCryslSafe.java`和`JavaCryslUnsafe.java`。


