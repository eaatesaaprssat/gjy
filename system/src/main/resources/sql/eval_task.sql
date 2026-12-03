CREATE TABLE eval_task (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    system_id BIGINT NOT NULL COMMENT '关联业务系统ID',
    task_name VARCHAR(100) NOT NULL COMMENT '任务名称',
    task_status TINYINT COMMENT '0待执行 1执行中 2已完成 3失败',
    create_user BIGINT NOT NULL COMMENT '创建人sys_user.id',
    create_time DATETIME DEFAULT NOW(),
    catalog_connected TINYINT NULL COMMENT '创建任务时配置已接入',
    failure_message VARCHAR(1000) NULL,
    finish_time DATETIME NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='测评任务';

INSERT INTO eval_task(system_id,task_name,task_status,create_user,create_time,finish_time) VALUES
(1,'6月客户系统密码安全测评',2,3,'2026-06-01 09:00:00','2026-06-01 17:20:00'),
(2,'数据网关国密合规扫描',1,3,'2026-06-16 10:00:00',NULL),
(3,'存储平台月度安全测评',0,2,'2026-06-17 08:30:00',NULL),
(4,'中间件基线检测',2,3,'2026-06-10 14:00:00','2026-06-10 16:40:00');