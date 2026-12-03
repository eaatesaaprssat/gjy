# Python 数据保护规则

`storage.flow.json`检查SQLite/ORM/Redis/文件/日志写入前是否存在加密或专用口令哈希；
`transport.flow.json`检查requests/httpx/aiohttp/socket/gRPC/MQ出口是否使用TLS或应用层保护，
并检查`http://`、`verify=False`、`CERT_NONE`和关闭主机名验证。

`cache.flow.json`覆盖Django cache、Redis/aioredis、Flask-Caching、diskcache及Memcached；
`backup.flow.json`覆盖shutil复制、SQLite backup、tar/zip归档、pickle和对象存储备份；
`export.flow.json`覆盖CSV、pandas、JSON、pickle、Excel及Flask/Django/FastAPI下载响应。

文件只有在Python导入项命中规则`IMPORTS`时才执行。数据由Joern DDG从`SOURCES`追踪到
`SINKS`，路径中的`PROTECTORS`产生保护谓词。可在JSON中追加业务DAO、HTTP客户端和加密封装API。

`classic_protocols.flow.json`覆盖SSLv2/SSLv3/TLS 1.0/TLS 1.1、HTTP/FTP/Telnet/LDAP明文URI、
LDAP空凭据和SMTP未STARTTLS；IMAP、POP3的TLS调用顺序使用独立规则文件，避免未导入相关库时误报。
