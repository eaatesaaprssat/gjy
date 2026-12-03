package com.mapper;

import com.entity.PrivacyComplianceRun;
import com.entity.PrivacyRuleRecord;
import org.apache.ibatis.annotations.*;
import java.util.List;

public interface PrivacyComplianceMapper {
    @Select("SELECT r.id,r.rule_code,r.domain_code,d.domain_name,r.rule_name,r.severity,r.applicability,"+
            "r.disclosure_checkable,r.categories_json,r.verbs_json,r.required_elements_json,r.legal_basis,r.sort_order " +
            "FROM compliance_rule r JOIN compliance_domain d ON d.domain_code=r.domain_code " +
            "WHERE r.enabled=1 AND d.enabled=1 ORDER BY d.sort_order,r.sort_order")
    List<PrivacyRuleRecord> selectEnabledRules();

    @Insert("INSERT INTO compliance_check_run(owner_id,file_name,csv_row_count,checked_at,conclusion,total_rules,compliant_rules,"+
            "non_compliant_rules,not_applicable_rules,manual_review_rules) VALUES(${@com.security.UserContext@ownerId()},#{fileName},#{csvRowCount},NOW(),#{conclusion},"+
            "#{totalRules},#{compliantRules},#{nonCompliantRules},#{notApplicableRules},#{manualReviewRules})")
    @Options(useGeneratedKeys=true,keyProperty="id")
    int insertRun(PrivacyComplianceRun run);

    @Insert("INSERT INTO compliance_check_finding(owner_id,run_id,rule_code,status,missing_elements,evidence_text,legal_basis) " +
            "VALUES(${@com.security.UserContext@ownerId()},#{runId},#{ruleCode},#{status},#{missingElements},#{evidenceText},#{legalBasis})")
    int insertFinding(@Param("runId")Long runId,@Param("ruleCode")String ruleCode,@Param("status")String status,
                      @Param("missingElements")String missing,@Param("evidenceText")String evidence,@Param("legalBasis")String basis);
}
