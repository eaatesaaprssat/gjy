package com.privacycompliance;

import com.privacycompliance.model.PolicyFrame;
import org.apache.commons.csv.CSVFormat;
import org.apache.commons.csv.CSVParser;
import org.apache.commons.csv.CSVRecord;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class PolicyCsvParser {
    private static final Set<String> CATEGORIES = Set.of("FPCU", "UCC", "TPSC", "DR", "UAED", "SKIP");
    private static final Pattern ROLE = Pattern.compile("['\"]([A-Z_]+)['\"]\\s*:\\s*\\[(.*?)]");
    private static final Pattern VALUE = Pattern.compile("['\"](.*?)['\"]");

    public List<PolicyFrame> parse(InputStream input) throws IOException {
        try (Reader reader = new InputStreamReader(stripBom(input), StandardCharsets.UTF_8);
             CSVParser parser = CSVFormat.DEFAULT.builder().setHeader().setSkipHeaderRecord(true)
                     .setIgnoreEmptyLines(true).setTrim(true).build().parse(reader)) {
            validate(parser.getHeaderMap().keySet());
            List<PolicyFrame> result = new ArrayList<>();
            int row = 1;
            for (CSVRecord record : parser) {
                row++;
                Set<String> categories = new LinkedHashSet<>();
                String second = get(record, "second_layer").toUpperCase(Locale.ROOT);
                if (!second.isBlank()) categories.add(second);
                CATEGORIES.forEach(c -> { if ("1".equals(get(record, c))) categories.add(c); });
                result.add(new PolicyFrame(row, get(record,"sentences"), get(record,"semantic_frames"),
                        get(record,"verb"), get(record,"srl_labeled"), get(record,"first_layer"), second,
                        categories, parseRoles(get(record,"privacy_role_map"))));
            }
            if (result.isEmpty()) throw new IllegalArgumentException("CSV 中没有数据行");
            return result;
        }
    }

    private void validate(Set<String> headers) {
        Set<String> names = new HashSet<>();
        headers.forEach(h -> names.add(h.replace("\uFEFF", "").trim()));
        List<String> required = List.of("sentences","verb","srl_labeled","first_layer","second_layer","privacy_role_map");
        List<String> missing = required.stream().filter(h -> !names.contains(h)).toList();
        if (!missing.isEmpty()) throw new IllegalArgumentException("CSV 缺少必要列：" + String.join("、", missing));
    }

    private Map<String,String> parseRoles(String raw) {
        Map<String,String> roles = new LinkedHashMap<>();
        Matcher blocks = ROLE.matcher(raw == null ? "" : raw);
        while (blocks.find()) {
            List<String> values = new ArrayList<>(); Matcher value = VALUE.matcher(blocks.group(2));
            while (value.find()) values.add(value.group(1));
            roles.put(blocks.group(1), String.join(" ", values));
        }
        return roles;
    }

    private String get(CSVRecord r, String key) { return r.isMapped(key) && r.get(key) != null ? r.get(key).trim() : ""; }
    private InputStream stripBom(InputStream input) throws IOException {
        PushbackInputStream stream = new PushbackInputStream(input, 3); byte[] bom = stream.readNBytes(3);
        if (!(bom.length == 3 && bom[0] == (byte)0xEF && bom[1] == (byte)0xBB && bom[2] == (byte)0xBF)) stream.unread(bom);
        return stream;
    }
}
