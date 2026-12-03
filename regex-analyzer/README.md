# regex-analyzer（正则补充检测器）

本模块作为 CrySL/Joern/API 语义检测的补充层。它保留原 CryptoAnalyzer 的多语言扫描能力，
并额外执行不依赖 import 的经典密码问题正则兜底；由于正则结果需要人工复核，接入主系统后
所有告警统一按低危处理。

业务系统密码相关代码扫描与分析工具。针对 JeecgBoot、RuoYi 等 Java 业务框架，使用 OpenSSL/Crypto++ 的 C/C++ 项目，以及 Django/Flask 等 Python 项目，自动发现、分析并报告项目中与密码、加密、哈希、凭证相关的代码及安全风险。

## 架构

```
Scanner (找)  →  Analyzer (分析)  →  Rules (插件化规则)  →  Report (输出)
```

| 层级 | 职责 | 核心类 |
|------|------|--------|
| **Scanner** | 递归扫描项目，识别密码相关代码 | `ProjectScanner`, `DirectoryScanner`, `JavaFileScanner`, `CppFileScanner`, `PythonFileScanner` |
| **Analyzer** | Import/API/注解/调用链/风险分析，输出 `CryptoResult` | `CryptoAnalyzer`, `ImportAnalyzer`, `ApiAnalyzer`, `CallChainAnalyzer`, `RiskDetector` |
| **Rules** | 插件化算法规则（AES/BCrypt/JWT/RSA/SM4） | `RuleEngine`, `RuleRegistry`, `*Rule` |
| **Report** | 多格式报告（Console/JSON/Markdown/HTML） | `ReportService`, `*ReportGenerator` |

详细库调用与规则测评说明见仓库根目录 [README.md](../README.md)。

## 快速开始

```bash
mvn clean package
java -jar "target/crypto-analyzer-1.0.0-SNAPSHOT-jar-with-dependencies.jar" "C:\Users\郭俊义\Desktop\数据安全与密码应用安全测评系统\7.1静态模块调研\test_code"
java -jar target/crypto-analyzer-1.0.0-SNAPSHOT.jar D:/projects/ruoyi markdown
java -jar target/crypto-analyzer-1.0.0-SNAPSHOT.jar D:/projects/my-app html
```

## 作为库调用

宿主系统（本仓库主工程）将本模块打包为 `jar-with-dependencies` 放到 `lib/`，测评时注入数据库规则：

```java
AnalysisPipeline pipeline = AnalysisPipeline.builder()
        .reportFormat(ReportGenerator.Format.MARKDOWN)
        .matchRules(matchRulesFromDb)   // List<MatchRuleDef>
        .importantRulesFirst(true)
        .build();

PipelineResult result = pipeline.run("D:/projects/jeecg-boot");
List<MatchEvalResult> matchResults = result.getMatchResults();
```

未注入 `matchRules` 时回退到内置 AES/BCrypt/JWT/RSA/SM4 插件规则。

### 规则测评（可部分完成）

`RuleBasedEvaluator` 按 `priority` 升序执行：

1. DENY 算法/模式命中即 FAIL
2. 硬编码密钥、弱随机、固定 IV
3. 可提取的密钥长度不在允许集合
4. CONDITIONAL 发现但无法核验 IV/完整性时 UNKNOWN

静态分析不完整时不得判 PASS。

## Analyzer 层

| 子模块 | 功能 |
|--------|------|
| `ImportAnalyzer` | Java import、C++ `#include`（OpenSSL、Crypto++、libsodium 等）、Python import（hashlib、cryptography、PyJWT 等） |
| `ApiAnalyzer` | Java Cipher/BCrypt/JWT、C++ EVP/MD5/AES/RSA/jwt、Python hashlib/bcrypt/jwt/Fernet 等 API |
| `AnnotationAnalyzer` | @PreAuthorize、@Secured、@EnableWebSecurity 等 |
| `CallChainAnalyzer` | Controller/Handler → Service → Crypto API，识别登录/注册/Token 场景 |
| `RiskDetector` | MD5、DES、ECB、硬编码密钥、JWT none 算法、RSA 弱密钥等 |

最终输出 **`CryptoResult`**。

## Rules 层

| 规则 | 检测内容 |
|------|---------|
| `BCryptRule` | BCrypt 正确使用 / MD5 弱哈希替代 |
| `JWTRule` | none 算法、硬编码密钥、弱 HMAC 密钥 |
| `AESRule` | ECB 模式、静态 IV |
| `RSARule` | 弱密钥长度、PKCS1 填充 |
| `SM4Rule` | ECB 模式、硬编码国密密钥 |

## 支持语言

| 语言 | 扫描文件 | 分析能力 |
|------|----------|----------|
| **Java** | `.java` | AST 精确扫描 + 行级降级 |
| **C/C++** | `.cpp` `.cc` `.cxx` `.h` `.hpp` `.hxx` | 结构启发式扫描 + 关键字匹配 |
| **Python** | `.py` | 结构启发式扫描 + 关键字匹配 |
| **配置** | `.xml` `.yml` `.yaml` `.properties` | 敏感配置项检测 |

## 构建验证

```bash
mvn -DskipTests package
```

正式依赖 JAR 构建后复制到 `system/lib/crypto-analyzer-1.0.0-SNAPSHOT-jar-with-dependencies.jar`。
历史测试源码、IDE 配置和构建缓存已按项目清理要求移除。
