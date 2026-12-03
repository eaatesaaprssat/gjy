# C/C++ 数据保护规则

`storage.flow.json`覆盖stdio/POSIX文件、SQLite/MySQL/PostgreSQL/Redis写入；
`transport.flow.json`覆盖socket、libcurl、OpenSSL TLS、gRPC和AMQP出口，并检查HTTP明文、
`SSL_VERIFY_NONE`以及libcurl证书/主机名校验关闭。

`cache.flow.json`覆盖hiredis、libmemcached、APR Memcache、Qt QCache、Poco及RocksDB；
`backup.flow.json`覆盖SQLite在线备份、filesystem/Windows复制、libarchive/ZIP、RocksDB备份；
`export.flow.json`覆盖数据库结果到stdio/iostream、RapidJSON、nlohmann JSON、CSV和Qt JSON输出。

规则仅对直接`#include`命中`IMPORTS`的文件执行。Joern c2cpg DDG用于证明数据经过EVP、
AEAD、HMAC、签名或口令哈希后再到出口。项目封装函数可直接追加到事件API正则。

`classic_protocols.flow.json`检查OpenSSL、mbedTLS、GnuTLS和libcurl的旧TLS版本、libcurl明文协议、
禁用TLS，以及OpenLDAP明文/匿名绑定；LDAP simple bind前还必须满足StartTLS调用顺序。
