# Java 数据保护规则

`storage.flow.json`覆盖JPA/JDBC、文件、Redis和日志出口；`transport.flow.json`覆盖JDK HTTP、
OkHttp、Spring Web、Socket、Kafka和RabbitMQ，并检测HTTP明文、信任全部证书及主机名绕过。

`cache.flow.json`覆盖Spring Cache、Redis、Jedis、Caffeine、Guava、Ehcache、Hazelcast和
Memcached；`backup.flow.json`覆盖Files/FileUtils复制、对象序列化、ZIP/TAR归档；
`export.flow.json`覆盖CSV、Jackson JSON、Apache POI Excel、JasperReports和Servlet下载输出。

Java `import`必须先命中规则`IMPORTS`。Joern Java CPG沿DDG验证请求/数据库来源到出口前是否
经过Cipher、PasswordEncoder、MAC、签名或TLS。企业DAO、SDK和KMS封装可通过API正则扩展。
