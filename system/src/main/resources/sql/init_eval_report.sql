-- 测评报告持久化表（存储 JAR 生成的 Markdown 报告）
CREATE TABLE IF NOT EXISTS eval_report (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    task_id BIGINT NOT NULL UNIQUE COMMENT '关联测评任务ID',
    report_content LONGTEXT COMMENT 'Markdown格式测评报告',
    conclusion VARCHAR(32) COMMENT '测评结论：合规/存在风险',
    risk_count INT DEFAULT 0 COMMENT '风险项总数',
    create_time DATETIME DEFAULT NOW()
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='测评报告';

-- 若 biz_system 表已存在但缺少字段，请手动执行以下语句（列已存在时会报错，可忽略）：
ALTER TABLE biz_system ADD COLUMN code VARCHAR(512) COMMENT '源码文件夹相对路径';
ALTER TABLE biz_system ADD COLUMN folder_name VARCHAR(255) COMMENT '原始文件夹名称';
ALTER TABLE biz_system ADD COLUMN file_count INT DEFAULT 0 COMMENT '上传文件总数';
