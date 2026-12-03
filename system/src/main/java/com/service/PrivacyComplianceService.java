package com.service;

import com.entity.PrivacyComplianceRun;
import com.entity.PrivacyRuleRecord;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.mapper.PrivacyComplianceMapper;
import com.privacycompliance.PrivacyComplianceChecker;
import com.privacycompliance.model.ComplianceResult;
import com.privacycompliance.model.RuleDefinition;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.web.multipart.MultipartFile;

import java.util.*;

@Service
public class PrivacyComplianceService {
    @Autowired private PrivacyComplianceMapper mapper;
    private final ObjectMapper json = new ObjectMapper();
    private final PrivacyComplianceChecker checker = new PrivacyComplianceChecker();

    public ComplianceResult check(MultipartFile file) throws Exception {
        validate(file);
        List<RuleDefinition> rules = mapper.selectEnabledRules().stream().map(this::toRule).toList();
        ComplianceResult result = checker.check(file.getInputStream(), rules);
        save(file.getOriginalFilename(), result);
        return result;
    }

    private RuleDefinition toRule(PrivacyRuleRecord r) {
        try {
            return new RuleDefinition(r.getRuleCode(),r.getDomainCode(),r.getDomainName(),r.getRuleName(),
                    r.getSeverity(),r.getApplicability(),Boolean.TRUE.equals(r.getDisclosureCheckable()),
                    json.readValue(r.getCategoriesJson(),new TypeReference<List<String>>(){}),
                    json.readValue(r.getVerbsJson(),new TypeReference<List<String>>(){}),
                    json.readValue(r.getRequiredElementsJson(),new TypeReference<List<RuleDefinition.RequiredElement>>(){}),
                    r.getLegalBasis());
        } catch (Exception e) { throw new IllegalStateException("规则 "+r.getRuleCode()+" 的 JSON 配置无效",e); }
    }

    private void save(String fileName, ComplianceResult result) {
        PrivacyComplianceRun run=new PrivacyComplianceRun();run.setFileName(fileName);run.setCsvRowCount(0);
        run.setConclusion(result.conclusion());run.setTotalRules(result.totalRules());run.setCompliantRules(result.compliantRules());
        run.setNonCompliantRules(result.nonCompliantRules());run.setNotApplicableRules(result.notApplicableRules());run.setManualReviewRules(result.manualReviewRules());
        mapper.insertRun(run);
        for(ComplianceResult.Finding f:result.findings()) mapper.insertFinding(run.getId(),f.ruleCode(),f.status(),String.join("；",f.missingElements()),String.join("\n",f.evidence()),f.legalBasis());
    }

    private void validate(MultipartFile file) {
        if(file==null||file.isEmpty()) throw new IllegalArgumentException("请选择 CSV 文件");
        String name=Optional.ofNullable(file.getOriginalFilename()).orElse("");
        if(!name.toLowerCase(Locale.ROOT).endsWith(".csv")) throw new IllegalArgumentException("仅支持 CSV 文件");
        if(file.getSize()>20L*1024*1024) throw new IllegalArgumentException("CSV 文件不能超过 20MB");
    }
}
