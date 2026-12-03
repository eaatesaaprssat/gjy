# PrivacyComplianceChecker

纯 Java 隐私政策完整性检测引擎，不依赖 Spring 或数据库。主系统从 MySQL 读取规则后，将 `RuleDefinition` 列表和 PolicyPulse CSV 输入 `PrivacyComplianceChecker.check(...)`。

构建：

```bash
mvn clean package
```

生成的 `target/privacy-compliance-checker-1.0.0.jar` 可复制到主系统 `lib` 目录。主系统的 `pom.xml` 已声明 `commons-csv` 运行依赖。

判定原则：适用规则的 `requiredElements` 全部出现才是 `COMPLIANT`；缺少任意一个即为 `NON_COMPLIANT`。规则内部每个要素的角色和关键词互为替代证据。
