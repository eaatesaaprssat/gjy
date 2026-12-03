-- 业务系统表增加源码语言字段（支持 Java / C/C++ / 配置 自动识别）
ALTER TABLE biz_system
    ADD COLUMN code_languages VARCHAR(64) DEFAULT NULL COMMENT '检测语言：Java,C/C++,配置' AFTER file_count;
