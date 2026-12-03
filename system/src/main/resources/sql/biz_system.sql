CREATE TABLE biz_system (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    system_name VARCHAR(100) NOT NULL COMMENT '业务系统名称',
    system_type TINYINT COMMENT '1业务系统 2配置文件',
    access_status TINYINT DEFAULT 1 COMMENT '接入状态0未接入1已接入',
    compliance_level TINYINT DEFAULT 3 COMMENT '合规等级1高危2中危3低危4合规',
    code VARCHAR(512) COMMENT '源码文件夹相对路径',
    folder_name VARCHAR(255) COMMENT '原始文件夹名称',
    file_count INT DEFAULT 0 COMMENT '上传文件总数',
    code_languages VARCHAR(64) DEFAULT NULL COMMENT '检测语言：Java,C/C++,配置',
    create_time DATETIME DEFAULT NOW()
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='被测业务系统';

-- 测试数据
INSERT INTO biz_system(system_name,system_type,access_status,compliance_level) VALUES
('客户管理后台',1,1,2),
('数据交换网关',2,1,1),
('文件管理系统',1,1,4),
('消息中间件服务',2,0,3),
('统一认证平台',1,1,2);
