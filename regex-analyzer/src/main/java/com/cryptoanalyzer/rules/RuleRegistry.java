package com.cryptoanalyzer.rules;

import com.cryptoanalyzer.analyzer.model.CryptoResult;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.ServiceLoader;

/**
 * 规则注册表。
 * <p>管理所有已注册的 Rule 插件，支持默认内置规则和 SPI 扩展规则。</p>
 */
public class RuleRegistry {

    private final List<Rule> rules = new ArrayList<>();

    /**
     * 加载默认内置规则及 SPI 扩展规则。
     */
    public RuleRegistry() {
        registerDefaults();
        loadSpiRules();
    }

    private void registerDefaults() {
        register(new BCryptRule());
        register(new JWTRule());
        register(new AESRule());
        register(new RSARule());
        register(new SM4Rule());
    }

    private void loadSpiRules() {
        ServiceLoader.load(Rule.class).forEach(this::register);
    }

    public void register(Rule rule) {
        rules.add(rule);
        rules.sort(Comparator.comparingInt(Rule::getPriority));
    }

    public List<Rule> getRules() {
        return List.copyOf(rules);
    }

    public Rule getRuleById(String id) {
        return rules.stream()
                .filter(r -> r.getId().equals(id))
                .findFirst()
                .orElse(null);
    }
}
