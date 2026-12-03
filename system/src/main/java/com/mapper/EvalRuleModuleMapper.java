package com.mapper;

import com.entity.EvalRuleModule;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;

import java.util.List;

public interface EvalRuleModuleMapper {

    @Select("SELECT * FROM eval_rule_module ORDER BY sort_no ASC")
    List<EvalRuleModule> selectAll();

    @Select("SELECT * FROM eval_rule_module WHERE module_code = #{moduleCode}")
    EvalRuleModule selectByCode(@Param("moduleCode") String moduleCode);
}
