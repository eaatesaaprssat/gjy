# -*- coding: utf-8 -*-
"""Generate init_match_rule.sql from 匹配规则.xlsx"""
from pathlib import Path
import openpyxl

ROOT = Path(__file__).resolve().parents[1]
XLSX = ROOT / "匹配规则.xlsx"
OUT = ROOT / "src" / "main" / "resources" / "sql" / "init_match_rule.sql"


def esc(v):
    if v is None:
        return "NULL"
    s = str(v).strip()
    if s == "":
        return "NULL"
    return "'" + s.replace("\\", "\\\\").replace("'", "''") + "'"


def num(v):
    if v is None or str(v).strip() == "":
        return "NULL"
    s = str(v).strip()
    try:
        return str(int(float(s)))
    except ValueError:
        return esc(s)


def tiny(v):
    if v is None or str(v).strip() == "":
        return "NULL"
    s = str(v).strip()
    if s in ("0", "1"):
        return s
    return num(v)


def priority(status, match_key):
    key = (match_key or "").upper()
    st = (status or "").upper()
    important = any(x in key for x in ["DES", "MD5", "SHA-1", "SHA1", "RC4", "ECB", "PKCS1V15-ENC"])
    if st == "DENY":
        return 1 if important else 10
    if st == "CONDITIONAL":
        if important or "CBC" in key or "ECB" in key:
            return 20
        return 50
    if important:
        return 30
    return 80


def insert_vals(vals):
    return "    (" + ", ".join(vals) + ")"


COLS = """module_code, rule_code, match_key, algorithm_id, algorithm_family, usage_purpose, allow_status,
    code_name_regex, api_name_regex, key_len_allowed, min_security_bits, curve_or_param_set, digest_allowed,
    work_mode_allowed, padding_allowed, config_consistency, forbid_downgrade, standard_codes, tag_len_allowed,
    key_param_check, key_len_rule_type, algorithm_param_min, work_mode, iv_len_allowed, tag_min_bits,
    salt_min_bytes, iter_min, memory_min_kib, param_meaning, key_type, key_len_min_bits, gen_source_allowed,
    storage_media_allowed, code_key_regex, random_source_allowed, iv_required, iv_unique, iv_unpredictable,
    forbid_fixed, forbid_reuse, ephemeral_required, weak_random_regex, ephemeral_lower, ephemeral_upper, priority, status"""


def main():
    wb = openpyxl.load_workbook(XLSX, data_only=True)
    lines = [
        "-- 完整匹配规则入库脚本",
        "-- 来源：匹配规则.xlsx（国密应用 / 常见算法模式 / 密钥管理 / 随机值初始值 / 参数说明）",
        "-- 数据库：data_crypto_evaluate",
        "USE data_crypto_evaluate;",
        "",
        "SET NAMES utf8mb4;",
        "",
        "DROP TABLE IF EXISTS eval_match_rule;",
        "DROP TABLE IF EXISTS eval_rule_param_desc;",
        "DROP TABLE IF EXISTS eval_rule_module;",
        "",
        """CREATE TABLE eval_rule_module (
    id INT AUTO_INCREMENT PRIMARY KEY,
    module_code VARCHAR(16) NOT NULL UNIQUE COMMENT '模块编码 GM/CA/KM/RV',
    module_name VARCHAR(64) NOT NULL COMMENT '模块名称',
    sort_no INT NOT NULL COMMENT '展示顺序',
    description VARCHAR(512) DEFAULT NULL COMMENT '模块说明',
    rule_count INT DEFAULT 0 COMMENT '规则条数',
    status TINYINT NOT NULL DEFAULT 1 COMMENT '0禁用 1启用',
    create_time DATETIME DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='四种测评规则模块';
""",
        """CREATE TABLE eval_match_rule (
    id INT AUTO_INCREMENT PRIMARY KEY,
    module_code VARCHAR(16) NOT NULL COMMENT '所属模块 GM/CA/KM/RV',
    rule_code VARCHAR(16) NOT NULL COMMENT '规则编号',
    match_key VARCHAR(64) NOT NULL COMMENT '匹配键',
    algorithm_id VARCHAR(64) DEFAULT NULL COMMENT '算法标识',
    algorithm_family VARCHAR(32) DEFAULT NULL COMMENT '算法族',
    usage_purpose VARCHAR(64) DEFAULT NULL COMMENT '用途',
    allow_status VARCHAR(16) NOT NULL COMMENT 'ALLOW/CONDITIONAL/DENY',
    code_name_regex VARCHAR(512) DEFAULT NULL COMMENT '代码名称正则',
    api_name_regex VARCHAR(512) DEFAULT NULL COMMENT 'API名称正则',
    key_len_allowed VARCHAR(64) DEFAULT NULL COMMENT '密钥长度允许值_位',
    min_security_bits VARCHAR(32) DEFAULT NULL COMMENT '最小安全强度_位',
    curve_or_param_set VARCHAR(128) DEFAULT NULL COMMENT '曲线或参数集允许值',
    digest_allowed VARCHAR(128) DEFAULT NULL COMMENT '摘要算法允许值',
    work_mode_allowed VARCHAR(64) DEFAULT NULL COMMENT '工作模式允许值',
    padding_allowed VARCHAR(128) DEFAULT NULL COMMENT '填充允许值',
    config_consistency TINYINT DEFAULT NULL COMMENT '代码配置一致性',
    forbid_downgrade TINYINT DEFAULT NULL COMMENT '禁止降级',
    standard_codes VARCHAR(512) DEFAULT NULL COMMENT '标准编号',
    tag_len_allowed VARCHAR(128) DEFAULT NULL COMMENT '认证标签长度允许值_位',
    key_param_check VARCHAR(64) DEFAULT NULL COMMENT '密钥参数校验方式',
    key_len_rule_type VARCHAR(32) DEFAULT NULL COMMENT '密钥长度规则类型',
    algorithm_param_min VARCHAR(32) DEFAULT NULL COMMENT '算法参数最小值_位',
    work_mode VARCHAR(64) DEFAULT NULL COMMENT '工作模式',
    iv_len_allowed VARCHAR(64) DEFAULT NULL COMMENT 'IV长度允许值_位',
    tag_min_bits VARCHAR(32) DEFAULT NULL COMMENT '认证标签最小长度_位',
    salt_min_bytes INT DEFAULT NULL COMMENT '盐最小长度_字节',
    iter_min INT DEFAULT NULL COMMENT '迭代次数最小值',
    memory_min_kib INT DEFAULT NULL COMMENT '内存最小值_KiB',
    param_meaning VARCHAR(64) DEFAULT NULL COMMENT '参数含义',
    key_type VARCHAR(32) DEFAULT NULL COMMENT '密钥类型',
    key_len_min_bits VARCHAR(32) DEFAULT NULL COMMENT '密钥长度最小值_位',
    gen_source_allowed VARCHAR(256) DEFAULT NULL COMMENT '生成源允许值',
    storage_media_allowed VARCHAR(256) DEFAULT NULL COMMENT '存储介质允许值',
    code_key_regex VARCHAR(512) DEFAULT NULL COMMENT '代码密钥正则',
    random_source_allowed VARCHAR(256) DEFAULT NULL COMMENT '随机源允许值',
    iv_required TINYINT DEFAULT NULL COMMENT 'IV或Nonce必须存在',
    iv_unique TINYINT DEFAULT NULL COMMENT 'IV或Nonce必须唯一',
    iv_unpredictable TINYINT DEFAULT NULL COMMENT 'IV必须不可预测',
    forbid_fixed TINYINT DEFAULT NULL COMMENT '禁止固定值',
    forbid_reuse TINYINT DEFAULT NULL COMMENT '禁止重复使用',
    ephemeral_required TINYINT DEFAULT NULL COMMENT '临时随机值必须存在',
    weak_random_regex VARCHAR(512) DEFAULT NULL COMMENT '代码随机源禁止正则',
    ephemeral_lower VARCHAR(32) DEFAULT NULL COMMENT '临时随机值下界',
    ephemeral_upper VARCHAR(32) DEFAULT NULL COMMENT '临时随机值上界',
    priority INT NOT NULL DEFAULT 80 COMMENT '越小越优先，DENY与弱算法优先',
    status TINYINT NOT NULL DEFAULT 1 COMMENT '0禁用 1启用',
    create_time DATETIME DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uk_rule_code (rule_code),
    KEY idx_module (module_code),
    KEY idx_allow (allow_status),
    KEY idx_priority (priority)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='完整匹配规则';
""",
        """CREATE TABLE eval_rule_param_desc (
    id INT AUTO_INCREMENT PRIMARY KEY,
    category VARCHAR(32) NOT NULL COMMENT '类别',
    param_name VARCHAR(64) NOT NULL COMMENT '参数或枚举值',
    meaning VARCHAR(512) DEFAULT NULL COMMENT '含义',
    match_method VARCHAR(64) DEFAULT NULL COMMENT '建议匹配方法',
    example VARCHAR(512) DEFAULT NULL COMMENT '代码判定示例'
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='匹配规则参数说明';
""",
    ]

    def collect(sheet_name):
        ws = wb[sheet_name]
        rows = []
        for i, row in enumerate(ws.iter_rows(values_only=True), 1):
            if i < 5:
                continue
            if not row[0]:
                continue
            rows.append(row)
        return rows

    gm_rows = collect("1国密应用")
    ca_rows = collect("2常见算法模式")
    km_rows = collect("3密钥管理")
    rv_rows = collect("4随机值初始值")
    counts = {"GM": len(gm_rows), "CA": len(ca_rows), "KM": len(km_rows), "RV": len(rv_rows)}

    modules = [
        ("GM", "国密应用", 1,
         "第一部分：SM2/SM3/SM4/SM9/ZUC 等国密算法代码匹配规则。0=国标未给统一数值或不适用；集合值使用 | 分隔。"),
        ("CA", "常见算法模式", 2,
         "第二部分：AES/RSA/ECDSA/SHA 等国际常见算法与模式。CONDITIONAL 需联查密钥管理与随机值规则。"),
        ("KM", "密钥管理", 3,
         "第三部分：密钥生成源、存储介质与硬编码检测。最大轮换周期=0 表示需由项目策略配置。"),
        ("RV", "随机值与初始值", 4,
         "第四部分：随机源、IV/Nonce、盐与弱随机检测。无法静态确认的项判定为 UNKNOWN。"),
    ]
    lines.append("INSERT INTO eval_rule_module (module_code, module_name, sort_no, description, rule_count, status) VALUES")
    for i, (code, name, sort, desc) in enumerate(modules):
        comma = "," if i < 3 else ";"
        lines.append(f"  ({esc(code)}, {esc(name)}, {sort}, {esc(desc)}, {counts[code]}, 1){comma}")
    lines.append("")

    gm_sqls = []
    for r in gm_rows:
        status = str(r[5] or "")
        prio = priority(status, str(r[1] or ""))
        vals = [
            esc("GM"), esc(r[0]), esc(r[1]), esc(r[2]), esc(r[3]), esc(r[4]), esc(r[5]),
            esc(r[6]), esc(r[7]), esc(r[8]), esc(r[9]), esc(r[10]), esc(r[11]),
            esc(r[12]), esc(r[13]), tiny(r[14]), tiny(r[15]), esc(r[16]), esc(r[17]),
            esc(r[18]), esc(r[19]),
            "NULL", "NULL", "NULL", "NULL",
            "NULL", "NULL", "NULL", "NULL", "NULL", "NULL", "NULL",
            "NULL", "NULL", "NULL", "NULL", "NULL", "NULL",
            "NULL", "NULL", "NULL", "NULL", "NULL", "NULL",
            str(prio), "1",
        ]
        gm_sqls.append(insert_vals(vals))
    lines.append("-- ========== 第一部分 国密应用 ==========")
    lines.append("INSERT INTO eval_match_rule (" + COLS + ") VALUES")
    lines.append(",\n".join(gm_sqls) + ";")
    lines.append("")

    ca_sqls = []
    for r in ca_rows:
        status = str(r[5] or "")
        prio = priority(status, str(r[1] or ""))
        vals = [
            esc("CA"), esc(r[0]), esc(r[1]), esc(r[2]), esc(r[3]), esc(r[4]), esc(r[5]),
            esc(r[6]), esc(r[7]), esc(r[8]),
            "NULL", "NULL",
            esc(r[14]), esc(r[10]), esc(r[13]),
            "NULL", "NULL",
            esc(r[18]), "NULL", "NULL",
            esc(r[20]), esc(r[9]), esc(r[10]), esc(r[11]), esc(r[12]),
            num(r[15]), num(r[16]), num(r[17]),
            esc(r[19]),
            "NULL", "NULL", "NULL", "NULL", "NULL", "NULL",
            "NULL", "NULL", "NULL", "NULL", "NULL", "NULL", "NULL", "NULL", "NULL",
            str(prio), "1",
        ]
        ca_sqls.append(insert_vals(vals))
    lines.append("-- ========== 第二部分 常见算法模式 ==========")
    lines.append("INSERT INTO eval_match_rule (" + COLS + ") VALUES")
    lines.append(",\n".join(ca_sqls) + ";")
    lines.append("")

    km_sqls = []
    for r in km_rows:
        status = str(r[9] or "")
        prio = min(priority(status, str(r[1] or "")), 15)
        vals = [
            esc("KM"), esc(r[0]), esc(r[1]), esc(r[2]),
            "NULL", "NULL",
            esc(r[9]),
            "NULL", "NULL",
            esc(r[4]), "NULL", "NULL", "NULL", "NULL", "NULL", "NULL", "NULL",
            esc(r[10]), "NULL", "NULL",
            esc(r[11]),
            "NULL", "NULL", "NULL", "NULL", "NULL", "NULL", "NULL", "NULL",
            esc(r[3]), esc(r[5]), esc(r[6]), esc(r[7]), esc(r[8]),
            "NULL", "NULL", "NULL", "NULL", "NULL", "NULL", "NULL", "NULL", "NULL", "NULL",
            str(prio), "1",
        ]
        km_sqls.append(insert_vals(vals))
    lines.append("-- ========== 第三部分 密钥管理 ==========")
    lines.append("INSERT INTO eval_match_rule (" + COLS + ") VALUES")
    lines.append(",\n".join(km_sqls) + ";")
    lines.append("")

    rv_sqls = []
    for r in rv_rows:
        status = str(r[15] or "")
        prio = min(priority(status, str(r[1] or "")), 18)
        vals = [
            esc("RV"), esc(r[0]), esc(r[1]), esc(r[2]),
            "NULL", "NULL",
            esc(r[15]),
            "NULL", "NULL",
            "NULL", "NULL", "NULL", "NULL",
            esc(r[3]), "NULL", "NULL", "NULL",
            esc(r[18]), "NULL", "NULL", "NULL", "NULL",
            esc(r[3]), esc(r[6]), esc(r[13]),
            num(r[12]), "NULL", "NULL", "NULL", "NULL", "NULL", "NULL", "NULL", "NULL",
            esc(r[4]), tiny(r[5]), tiny(r[7]), tiny(r[8]),
            tiny(r[9]), tiny(r[10]), tiny(r[11]),
            esc(r[14]), esc(r[16]), esc(r[17]),
            str(prio), "1",
        ]
        rv_sqls.append(insert_vals(vals))
    lines.append("-- ========== 第四部分 随机值与初始值 ==========")
    lines.append("INSERT INTO eval_match_rule (" + COLS + ") VALUES")
    lines.append(",\n".join(rv_sqls) + ";")
    lines.append("")

    param_sqls = []
    ws = wb["参数说明"]
    for i, row in enumerate(ws.iter_rows(values_only=True), 1):
        if i < 5 or not row[0]:
            continue
        param_sqls.append(
            f"    ({esc(row[0])}, {esc(row[1])}, {esc(row[2])}, {esc(row[3])}, {esc(row[4])})"
        )
    lines.append("-- ========== 参数说明 ==========")
    lines.append("INSERT INTO eval_rule_param_desc (category, param_name, meaning, match_method, example) VALUES")
    lines.append(",\n".join(param_sqls) + ";")
    lines.append("")
    total = sum(counts.values())
    lines.append(f"-- 规则统计：GM={counts['GM']} CA={counts['CA']} KM={counts['KM']} RV={counts['RV']} 合计={total}")

    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text("\n".join(lines), encoding="utf-8")
    print(f"wrote {OUT} size={OUT.stat().st_size}")
    print("counts", counts, "params", len(param_sqls))


if __name__ == "__main__":
    main()
