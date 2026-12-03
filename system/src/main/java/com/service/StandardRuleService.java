package com.service;

import com.cryptoanalyzer.rules.match.MatchRuleDef;
import com.entity.EvalMatchRule;
import com.entity.EvalRuleModule;
import com.entity.EvalRuleParamDesc;
import com.mapper.EvalMatchRuleMapper;
import com.mapper.EvalRuleModuleMapper;
import com.mapper.EvalRuleParamDescMapper;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.List;

@Service
public class StandardRuleService {

    @Autowired
    private EvalRuleModuleMapper evalRuleModuleMapper;
    @Autowired
    private EvalMatchRuleMapper evalMatchRuleMapper;
    @Autowired
    private EvalRuleParamDescMapper evalRuleParamDescMapper;

    public List<EvalRuleModule> getAllModules() {
        return evalRuleModuleMapper.selectAll();
    }

    public EvalRuleModule getModule(String moduleCode) {
        return evalRuleModuleMapper.selectByCode(moduleCode);
    }

    public List<EvalMatchRule> getMatchRulesByModule(String moduleCode) {
        return evalMatchRuleMapper.selectByModule(moduleCode);
    }

    public List<EvalMatchRule> getEnabledMatchRules() {
        return evalMatchRuleMapper.selectAllEnabled();
    }

    public List<EvalRuleParamDesc> getParamDescriptions() {
        return evalRuleParamDescMapper.selectAll();
    }

    public List<MatchRuleDef> toMatchRuleDefs(List<EvalMatchRule> rules) {
        List<MatchRuleDef> defs = new ArrayList<>();
        if (rules == null) {
            return defs;
        }
        for (EvalMatchRule rule : rules) {
            MatchRuleDef def = new MatchRuleDef();
            def.setModuleCode(rule.getModuleCode());
            def.setRuleCode(rule.getRuleCode());
            def.setMatchKey(rule.getMatchKey());
            def.setAlgorithmId(rule.getAlgorithmId());
            def.setAlgorithmFamily(rule.getAlgorithmFamily());
            def.setUsagePurpose(rule.getUsagePurpose());
            def.setAllowStatus(rule.getAllowStatus());
            def.setCodeNameRegex(rule.getCodeNameRegex());
            def.setApiNameRegex(rule.getApiNameRegex());
            def.setKeyLenAllowed(rule.getKeyLenAllowed());
            def.setKeyLenRuleType(rule.getKeyLenRuleType());
            def.setWorkMode(rule.getWorkMode());
            def.setWorkModeAllowed(rule.getWorkModeAllowed());
            def.setStandardCodes(rule.getStandardCodes());
            def.setCodeKeyRegex(rule.getCodeKeyRegex());
            def.setWeakRandomRegex(rule.getWeakRandomRegex());
            def.setParamMeaning(rule.getParamMeaning());
            def.setAlgorithmParamMin(rule.getAlgorithmParamMin());
            def.setPriority(rule.getPriority());
            def.setIvRequired(rule.getIvRequired());
            def.setForbidFixed(rule.getForbidFixed());
            defs.add(def);
        }
        return defs;
    }
}
