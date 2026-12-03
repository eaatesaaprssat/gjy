-- MySQL 8: read-only lists for the database browser. Install after the base schema.
USE data_crypto_evaluate;

CREATE OR REPLACE SQL SECURITY INVOKER VIEW v_sys_user_list AS
SELECT ROW_NUMBER() OVER (ORDER BY t.id) AS `序号`, t.id, t.username, t.real_name, t.role_type, t.phone, t.email,
       t.status, t.create_time, t.last_login, t.demo_initialized
FROM sys_user t ORDER BY t.id;

CREATE OR REPLACE SQL SECURITY INVOKER VIEW v_biz_system_list AS
SELECT ROW_NUMBER() OVER (ORDER BY t.id) AS `序号`, t.*
FROM biz_system t ORDER BY t.id;

CREATE OR REPLACE SQL SECURITY INVOKER VIEW v_eval_task_list AS
SELECT ROW_NUMBER() OVER (ORDER BY t.id) AS `序号`, t.*
FROM eval_task t ORDER BY t.id;

CREATE OR REPLACE SQL SECURITY INVOKER VIEW v_eval_report_list AS
SELECT ROW_NUMBER() OVER (ORDER BY t.id) AS `序号`, t.*
FROM eval_report t ORDER BY t.id;

CREATE OR REPLACE SQL SECURITY INVOKER VIEW v_risk_alarm_list AS
SELECT ROW_NUMBER() OVER (ORDER BY t.id) AS `序号`, t.*
FROM risk_alarm t ORDER BY t.id;

CREATE OR REPLACE SQL SECURITY INVOKER VIEW v_eval_match_rule_list AS
SELECT ROW_NUMBER() OVER (ORDER BY t.id) AS `序号`, t.*
FROM eval_match_rule t ORDER BY t.id;

CREATE OR REPLACE SQL SECURITY INVOKER VIEW v_eval_rule_module_list AS
SELECT ROW_NUMBER() OVER (ORDER BY t.id) AS `序号`, t.*
FROM eval_rule_module t ORDER BY t.id;

CREATE OR REPLACE SQL SECURITY INVOKER VIEW v_eval_rule_param_desc_list AS
SELECT ROW_NUMBER() OVER (ORDER BY t.id) AS `序号`, t.*
FROM eval_rule_param_desc t ORDER BY t.id;

CREATE OR REPLACE SQL SECURITY INVOKER VIEW v_compliance_domain_list AS
SELECT ROW_NUMBER() OVER (ORDER BY t.domain_code) AS `序号`, t.*
FROM compliance_domain t ORDER BY t.domain_code;

CREATE OR REPLACE SQL SECURITY INVOKER VIEW v_compliance_rule_list AS
SELECT ROW_NUMBER() OVER (ORDER BY t.id) AS `序号`, t.*
FROM compliance_rule t ORDER BY t.id;

CREATE OR REPLACE SQL SECURITY INVOKER VIEW v_compliance_check_run_list AS
SELECT ROW_NUMBER() OVER (ORDER BY t.id) AS `序号`, t.*
FROM compliance_check_run t ORDER BY t.id;

CREATE OR REPLACE SQL SECURITY INVOKER VIEW v_compliance_check_finding_list AS
SELECT ROW_NUMBER() OVER (ORDER BY t.id) AS `序号`, t.*
FROM compliance_check_finding t ORDER BY t.id;
