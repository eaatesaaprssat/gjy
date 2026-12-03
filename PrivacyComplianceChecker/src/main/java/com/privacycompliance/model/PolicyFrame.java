package com.privacycompliance.model;

import java.util.Map;
import java.util.Set;

public record PolicyFrame(int rowNumber, String sentence, String semanticFrame, String verb,
                          String srlLabeled, String firstLayer, String secondLayer,
                          Set<String> categories, Map<String, String> roles) {
    public String searchableText() {
        return String.join(" ", safe(sentence), safe(semanticFrame), safe(verb), safe(srlLabeled),
                safe(firstLayer), safe(secondLayer), String.join(" ", roles.values())).toLowerCase();
    }
    private static String safe(String value) { return value == null ? "" : value; }
}
