CREATE TABLE IF NOT EXISTS compliance_domain (
    domain_code VARCHAR(40) PRIMARY KEY,
    domain_name VARCHAR(100) NOT NULL,
    description VARCHAR(500),
    sort_order INT NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE
);

CREATE TABLE IF NOT EXISTS compliance_rule (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    rule_code VARCHAR(30) NOT NULL UNIQUE,
    domain_code VARCHAR(40) NOT NULL,
    rule_name VARCHAR(200) NOT NULL,
    severity VARCHAR(20) NOT NULL,
    applicability VARCHAR(40) NOT NULL,
    disclosure_checkable BOOLEAN NOT NULL DEFAULT TRUE,
    categories_json TEXT NOT NULL,
    verbs_json TEXT NOT NULL,
    required_elements_json TEXT NOT NULL,
    legal_basis VARCHAR(1000) NOT NULL,
    sort_order INT NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_rule_domain FOREIGN KEY (domain_code) REFERENCES compliance_domain(domain_code)
);

CREATE TABLE IF NOT EXISTS compliance_check_run (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    file_name VARCHAR(255) NOT NULL,
    csv_row_count INT NOT NULL,
    checked_at TIMESTAMP NOT NULL,
    conclusion VARCHAR(30) NOT NULL,
    total_rules INT NOT NULL,
    compliant_rules INT NOT NULL,
    non_compliant_rules INT NOT NULL,
    not_applicable_rules INT NOT NULL,
    manual_review_rules INT NOT NULL
);

CREATE TABLE IF NOT EXISTS compliance_check_finding (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    run_id BIGINT NOT NULL,
    rule_code VARCHAR(30) NOT NULL,
    status VARCHAR(30) NOT NULL,
    missing_elements TEXT,
    evidence_text TEXT,
    legal_basis VARCHAR(1000),
    CONSTRAINT fk_finding_run FOREIGN KEY (run_id) REFERENCES compliance_check_run(id)
);
