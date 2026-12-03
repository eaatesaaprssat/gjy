package com.mapper;

import com.entity.EvalRuleParamDesc;
import org.apache.ibatis.annotations.Select;

import java.util.List;

public interface EvalRuleParamDescMapper {

    @Select("SELECT * FROM eval_rule_param_desc ORDER BY id ASC")
    List<EvalRuleParamDesc> selectAll();
}
