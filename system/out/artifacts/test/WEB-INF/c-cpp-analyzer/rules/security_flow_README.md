# C/C++ 数据保护与身份鉴别规则

- `data_protection/storage.flow.json`：文件、SQLite/MySQL/PostgreSQL、Redis写入路径。
- `data_protection/transport.flow.json`：socket、libcurl、OpenSSL TLS、gRPC和AMQP传输路径。
- `data_protection/cache.flow.json`：Redis、Memcached、Qt/Poco和嵌入式缓存写入路径。
- `data_protection/backup.flow.json`：SQLite在线备份、文件复制、归档和RocksDB备份路径。
- `data_protection/export.flow.json`：数据库结果到CSV、JSON、文本或二进制导出文件的路径。
- `authentication/authentication.flow.json`：PAM、口令哈希、JWT、证书和OTP验证到Session/Token建立的控制流。

Joern c2cpg提供CALL、DDG、CFG和调用图。规则通过`IMPORTS`绑定头文件，只有直接包含对应头文件的源文件执行该规则。
