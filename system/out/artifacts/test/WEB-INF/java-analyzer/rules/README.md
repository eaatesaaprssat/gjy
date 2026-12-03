# Java 数据保护与身份鉴别规则

- `data_protection/storage.flow.json`：追踪请求、数据库读取等来源到JPA/JDBC、文件、Redis和日志出口，要求路径中出现加密、MAC、签名或口令哈希。
- `data_protection/transport.flow.json`：追踪敏感数据到HTTP、Socket、Kafka、RabbitMQ出口，接受HTTPS/TLS或应用层密码保护，并直接检查明文HTTP、信任全部证书和关闭主机名校验。
- `data_protection/cache.flow.json`：追踪敏感数据进入本地或分布式缓存前是否加密。
- `data_protection/backup.flow.json`：追踪文件复制、对象序列化和ZIP/TAR备份归档前是否加密。
- `data_protection/export.flow.json`：追踪CSV、JSON、Excel、报表和下载响应导出前是否加密或签名。
- `authentication/authentication.flow.json`：把口令哈希、JWT签名、证书和OTP验证建模为`identityVerified`，要求创建Session、Token或安全上下文之前存在足够强度的验证。

规则使用Joern Java CPG的DDG、CFG和调用图。只有Java导入段命中规则`IMPORTS`的文件才进入分析。

