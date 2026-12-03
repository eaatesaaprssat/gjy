package com.privacycompliance;

import com.privacycompliance.model.*;
import java.io.*;
import java.util.*;

public class PrivacyComplianceChecker {
    private final PolicyCsvParser parser = new PolicyCsvParser();

    public ComplianceResult check(InputStream csv, List<RuleDefinition> rules) throws IOException {
        if (rules == null || rules.isEmpty()) throw new IllegalArgumentException("数据库中没有启用的合规规则");
        List<PolicyFrame> frames = parser.parse(csv);
        String text = frames.stream().map(PolicyFrame::searchableText).reduce("", (a,b) -> a + " " + b);
        Set<String> categories = new HashSet<>(); frames.forEach(f -> categories.addAll(f.categories()));
        List<ComplianceResult.Finding> findings = new ArrayList<>();
        for (RuleDefinition rule : rules) findings.add(evaluate(rule, frames, text, categories));
        int pass=count(findings,"COMPLIANT"), fail=count(findings,"NON_COMPLIANT"), na=count(findings,"NOT_APPLICABLE"), manual=count(findings,"MANUAL_REVIEW");
        String conclusion = fail > 0 ? "NON_COMPLIANT" : manual > 0 ? "MANUAL_REVIEW" : "COMPLIANT";
        return new ComplianceResult(conclusion, rules.size(), pass, fail, na, manual, summarize(findings), findings);
    }

    private ComplianceResult.Finding evaluate(RuleDefinition r, List<PolicyFrame> frames, String text, Set<String> cats) {
        if (!applicable(r,text,cats)) return finding(r,"NOT_APPLICABLE",List.of(),List.of());
        if (!r.disclosureCheckable()) return finding(r,"MANUAL_REVIEW",List.of(),List.of("需核验实际制度、合同或安全措施"));
        List<PolicyFrame> candidates = frames.stream().filter(f -> r.categories().isEmpty() || f.categories().stream().anyMatch(r.categories()::contains)
                || r.verbs().stream().anyMatch(v -> f.verb().equalsIgnoreCase(v) || f.searchableText().contains(v.toLowerCase()))).toList();
        if (candidates.isEmpty()) candidates = frames;
        List<String> missing = new ArrayList<>(), evidence = new ArrayList<>();
        for (RuleDefinition.RequiredElement e : r.requiredElements()) {
            Optional<PolicyFrame> hit = candidates.stream().filter(f -> matches(f,e)).findFirst();
            if (hit.isEmpty()) missing.add(e.label());
            else evidence.add(e.label()+"：第 "+hit.get().rowNumber()+" 行 - "+abbreviate(hit.get().sentence()));
        }
        return finding(r, missing.isEmpty()?"COMPLIANT":"NON_COMPLIANT", missing, evidence);
    }

    private boolean matches(PolicyFrame f, RuleDefinition.RequiredElement e) {
        if (e.roles().stream().anyMatch(role -> f.roles().containsKey(role) && !f.roles().get(role).isBlank())) return true;
        String text=f.searchableText(); return e.keywords().stream().map(String::toLowerCase).anyMatch(text::contains);
    }
    private boolean applicable(RuleDefinition r,String t,Set<String> c) {
        return switch(r.applicability()) {
            case "ALWAYS" -> true;
            case "CATEGORY_ACTIVITY" -> r.categories().stream().anyMatch(c::contains) || r.verbs().stream().map(String::toLowerCase).anyMatch(t::contains);
            case "TRIGGER_SENSITIVE" -> any(t,"sensitive","biometric","敏感","生物识别","金融账户","医疗健康","行踪轨迹");
            case "TRIGGER_CHILD" -> any(t,"child","minor","guardian","儿童","未成年人","监护人","十四周岁");
            case "TRIGGER_AUTOMATED" -> any(t,"automated decision","profiling","personalized","自动化决策","画像","个性化推荐");
            case "TRIGGER_CROSS_BORDER" -> any(t,"cross-border","overseas","境外","跨境","出境");
            case "TRIGGER_EXTERNAL" -> c.contains("TPSC") || any(t,"third party","share","provide","transfer","第三方","共享","提供","转让","委托");
            case "TRIGGER_ACCOUNT" -> any(t,"account","register","cancel","账户","注册","注销");
            case "TRIGGER_CONSENT" -> any(t,"consent","agree","同意","授权");
            default -> true;
        };
    }
    private boolean any(String text,String... terms){return Arrays.stream(terms).map(String::toLowerCase).anyMatch(text::contains);}
    private ComplianceResult.Finding finding(RuleDefinition r,String s,List<String> m,List<String> e){return new ComplianceResult.Finding(r.code(),r.domainCode(),r.domainName(),r.name(),r.severity(),s,List.copyOf(m),List.copyOf(e),r.legalBasis());}
    private int count(List<ComplianceResult.Finding> f,String s){return (int)f.stream().filter(x->x.status().equals(s)).count();}
    private Map<String,ComplianceResult.DomainSummary> summarize(List<ComplianceResult.Finding> fs){Map<String,ComplianceResult.DomainSummary> m=new LinkedHashMap<>();fs.stream().map(ComplianceResult.Finding::domainCode).distinct().forEach(code->{List<ComplianceResult.Finding> l=fs.stream().filter(f->f.domainCode().equals(code)).toList();m.put(code,new ComplianceResult.DomainSummary(code,l.get(0).domainName(),l.size(),count(l,"COMPLIANT"),count(l,"NON_COMPLIANT"),count(l,"MANUAL_REVIEW")));});return m;}
    private String abbreviate(String s){if(s==null)return "";return s.length()<=140?s:s.substring(0,140)+"…";}
    public static void main(String[] args){System.out.println("PrivacyComplianceChecker 是可嵌入式规则检测库，请由 system 工程调用。");}
}
