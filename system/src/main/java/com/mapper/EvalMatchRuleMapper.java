package com.mapper;

import com.entity.EvalMatchRule;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;

import java.util.List;

public interface EvalMatchRuleMapper {

    @Select("SELECT r.*, m.module_name FROM eval_match_rule r " +
            "LEFT JOIN eval_rule_module m ON r.module_code = m.module_code " +
            "ORDER BY r.priority ASC, r.rule_code ASC")
    List<EvalMatchRule> selectAll();

    @Select("SELECT r.*, m.module_name FROM eval_match_rule r " +
            "LEFT JOIN eval_rule_module m ON r.module_code = m.module_code " +
            "WHERE r.status = 1 ORDER BY r.priority ASC, r.rule_code ASC")
    List<EvalMatchRule> selectAllEnabled();

    @Select("SELECT r.*, m.module_name FROM eval_match_rule r " +
            "LEFT JOIN eval_rule_module m ON r.module_code = m.module_code " +
            "WHERE r.module_code = #{moduleCode} ORDER BY r.priority ASC, r.rule_code ASC")
    List<EvalMatchRule> selectByModule(@Param("moduleCode") String moduleCode);

    @Select("SELECT * FROM eval_match_rule WHERE rule_code = #{ruleCode}")
    EvalMatchRule selectByCode(@Param("ruleCode") String ruleCode);
}
