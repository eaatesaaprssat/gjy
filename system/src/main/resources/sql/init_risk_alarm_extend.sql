-- 风险告警处置模块 - 扩展字段（如已存在可跳过）
USE data_crypto_evaluate;

ALTER TABLE risk_alarm ADD COLUMN handle_remark VARCHAR(512) DEFAULT NULL COMMENT '处置备注';
ALTER TABLE risk_alarm ADD COLUMN handle_time DATETIME DEFAULT NULL COMMENT '处置时间';
