package com.privacycompliance.model;

import java.util.List;

public record RuleDefinition(String code, String domainCode, String domainName, String name,
                             String severity, String applicability, boolean disclosureCheckable,
                             List<String> categories, List<String> verbs,
                             List<RequiredElement> requiredElements, String legalBasis) {
    public record RequiredElement(String code, String label, List<String> roles, List<String> keywords) {}
}
