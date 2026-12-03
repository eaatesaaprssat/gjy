CREATE TABLE sys_user (
    id BIGINT PRIMARY KEY AUTO_INCREMENT COMMENT '用户主键',
    username VARCHAR(50) NOT NULL UNIQUE COMMENT '登录账号',
    password VARCHAR(100) NOT NULL COMMENT 'PBKDF2 SHA-256 密码散列',
    real_name VARCHAR(30) NOT NULL COMMENT '真实姓名',
    role_type TINYINT NOT NULL COMMENT '角色：1系统管理员 4业务负责人',
    phone VARCHAR(20) COMMENT '手机号',
    email VARCHAR(100) COMMENT '邮箱',
    status TINYINT DEFAULT 1 COMMENT '状态：0禁用 1正常',
    create_time DATETIME DEFAULT NOW() COMMENT '创建时间',
    last_login DATETIME NULL COMMENT '最后登录时间',
    demo_initialized TINYINT NOT NULL DEFAULT 0 COMMENT '已初始化个人演示数据'
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='系统用户表';

-- 初始账户密码为 123456，数据库保存独立盐值的散列
INSERT INTO sys_user(username,password,real_name,role_type,phone,email) VALUES
('admin','pbkdf2$600000$avDUcTFdrAdQsRkc_fNbpw$Iehgho6BvbY4lJFqjZywYOAkX13dTvM5rddIROMh-sk','系统管理员',1,'13800001111','admin@eval.com'),
('biz_user','pbkdf2$600000$-wqs08K0S7WxRhdPJ_7xRQ$QSPxwcxC8KpXGlYcjLpWoM_aHMdY-ueBf-R1IlLkxh8','业务负责人',4,'13800004444','biz@eval.com');
INSERT INTO sys_user(username,password,real_name,role_type,status) VALUES('admin02','pbkdf2$600000$vfaepSz0W34y46-Ng0_HQw$6GprHzfeBDPeNNxfGzIEp7bQznhhQYmF2EFIX53yVEw','系统管理员 02',1,1);
INSERT INTO sys_user(username,password,real_name,role_type,status) VALUES('admin03','pbkdf2$600000$yuDBLrRmDcfXn_wtuzpa5A$I1WtP_QNvMg3ioZ5g7A1t9YJ25afO5bM3-ixj3mXE5M','系统管理员 03',1,1);
INSERT INTO sys_user(username,password,real_name,role_type,status) VALUES('admin04','pbkdf2$600000$t6mAQnEyPBXtzeW_S2mWlQ$M4eIis2OyiPiFxRXKB7utwsqXV0RckF5IoK2C2sgFcA','系统管理员 04',1,1);
INSERT INTO sys_user(username,password,real_name,role_type,status) VALUES('admin05','pbkdf2$600000$z8erwDCNZHsabXT0IsKgLA$_UGAENZ--uqkzBnr-ysEvDJE-uw-1MLSTLHnBV5tYZ4','系统管理员 05',1,1);
