# Python 数据保护与身份鉴别规则

- `data_protection/storage.flow.json`：数据库、文件、Redis、日志的敏感数据写入路径。
- `data_protection/transport.flow.json`：requests/httpx/aiohttp/socket/gRPC/MQ的传输路径、HTTPS和证书验证。
- `data_protection/cache.flow.json`：Django/Redis/Memcached/本地缓存写入路径。
- `data_protection/backup.flow.json`：shutil、SQLite backup、tar/zip和云对象备份路径。
- `data_protection/export.flow.json`：CSV、pandas、JSON、Excel和Web下载导出路径。
- `authentication/authentication.flow.json`：Django/Flask/FastAPI/JWT/口令哈希/证书/OTP验证到Session或Token建立的控制流。

分析使用Joern DDG追踪同一份数据，CFG和调用图验证身份鉴别发生在登录状态建立之前。只分析导入段命中规则`IMPORTS`的文件。

