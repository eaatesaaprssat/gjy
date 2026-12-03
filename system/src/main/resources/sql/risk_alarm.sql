CREATE TABLE risk_alarm (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    system_id BIGINT NOT NULL,
    task_id BIGINT NULL,
    risk_type TINYINT COMMENT '1国密算法 2密钥管理 3传输加密 4证书协议 5访问控制 6随机参数',
    risk_level TINYINT COMMENT '1高危 2中危 3低危',
    risk_desc TEXT COMMENT '风险描述',
    handle_status TINYINT DEFAULT 0 COMMENT '0未处置 1已整改 2忽略',
    create_time DATETIME DEFAULT NOW()
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='风险告警';

INSERT INTO risk_alarm(system_id,task_id,risk_type,risk_level,risk_desc,handle_status) VALUES
(2,1,1,1,'接口未使用国密SM2算法，存在明文传输风险',0),
(1,1,2,2,'密钥硬编码在配置文件，未做加密存储',0),
(1,1,5,3,'后台账号权限过大，缺少最小权限管控',1),
(4,2,3,1,'消息传输采用HTTP无加密通道',0),
(3,3,4,2,'证书过期30天内未更新',0);