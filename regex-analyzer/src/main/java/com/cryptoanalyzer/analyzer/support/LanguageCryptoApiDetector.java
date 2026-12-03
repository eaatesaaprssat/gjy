package com.cryptoanalyzer.analyzer.support;

import com.cryptoanalyzer.analyzer.model.CryptoAlgorithm;
import com.cryptoanalyzer.util.SourceFileType;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 按语言识别加密 API：必须「引入加密库」且「按该库方式调用算法」。
 */
public final class LanguageCryptoApiDetector {

    private static final Pattern JAVA_IMPORT = Pattern.compile(
            "^\\s*import\\s+(?:static\\s+)?([\\w.]+)"
    );
    private static final Pattern PYTHON_FROM_IMPORT = Pattern.compile(
            "^\\s*from\\s+([\\w.]+)\\s+import"
    );
    private static final Pattern PYTHON_IMPORT = Pattern.compile(
            "^\\s*import\\s+([\\w.]+(?:\\s*,\\s*[\\w.]+)*)"
    );
    private static final Pattern CPP_INCLUDE = Pattern.compile(
            "^\\s*#\\s*include\\s+[<\"]([^\">]+)[\">]"
    );

    private LanguageCryptoApiDetector() {
    }

    public record Detection(
            CryptoAlgorithm algorithm,
            String family,
            String apiName,
            String matchedText,
            int lineNumber
    ) {
    }

    public record LineHit(int lineNumber, String snippet, String apiName, CryptoAlgorithm algorithm) {
    }

    public static List<Detection> detect(CodeMeta.ClassMeta classMeta, CodeMeta.MethodMeta method) {
        if (classMeta == null || method == null) {
            return List.of();
        }
        String language = LanguageCryptoApiCatalog.normalizeLanguage(classMeta.getLanguage());
        String body = method.getBodyText() == null ? "" : method.getBodyText();
        String searchText = joinClassContext(classMeta, body);
        List<CryptoApiSignature> signatures = LanguageCryptoApiCatalog.forLanguage(language);
        List<Detection> results = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();

        for (CryptoApiSignature signature : signatures) {
            if (!hasLibraryEvidence(language, classMeta.getImports(), searchText, signature.importHints())) {
                continue;
            }
            Matcher matcher = signature.apiPattern().matcher(searchText);
            if (matcher.find()) {
                String key = signature.algorithm().name() + "|" + signature.apiName();
                if (seen.add(key)) {
                    results.add(new Detection(
                            signature.algorithm(),
                            signature.family(),
                            signature.apiName(),
                            matcher.group(),
                            method.getBeginLine()
                    ));
                }
            }
        }
        return results;
    }

    private static String joinClassContext(CodeMeta.ClassMeta classMeta, String body) {
        String fields = classMeta.getFieldTypes() == null ? "" : String.join(" ", classMeta.getFieldTypes());
        if (fields.isBlank()) {
            return body;
        }
        return fields + "\n" + body;
    }

    /**
     * 在整份源码中按行查找某算法族的真实 API 调用。
     *
     * @return 空列表表示该语言已支持该算法族但未命中；{@code null} 表示目录无此语言/算法，调用方可回退旧正则
     */
    public static List<LineHit> findLineHits(String language, List<String> imports, List<String> lines,
                                             String family, String requiredMode) {
        List<CryptoApiSignature> signatures = LanguageCryptoApiCatalog.forLanguageAndFamily(language, family);
        if (signatures.isEmpty()) {
            return null;
        }
        String joined = String.join("\n", lines);
        boolean libraryPresent = signatures.stream().anyMatch(signature ->
                hasLibraryEvidence(language, imports, joined, signature.importHints()));
        if (!libraryPresent) {
            return List.of();
        }

        Pattern modePattern = compileModePattern(requiredMode);
        List<LineHit> hits = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        for (int i = 0; i < lines.size(); i++) {
            String line = lines.get(i);
            if (isIgnorableLine(language, line)) {
                continue;
            }
            for (CryptoApiSignature signature : signatures) {
                Matcher matcher = signature.apiPattern().matcher(line);
                if (!matcher.find()) {
                    continue;
                }
                if (modePattern != null && !modePattern.matcher(line).find()) {
                    continue;
                }
                String key = (i + 1) + "|" + signature.apiName();
                if (seen.add(key)) {
                    hits.add(new LineHit(i + 1, line.trim(), signature.apiName(), signature.algorithm()));
                }
                break;
            }
        }
        return hits;
    }

    public static String detectLanguage(Path path) {
        if (path == null) {
            return "other";
        }
        String name = path.getFileName().toString();
        int dot = name.lastIndexOf('.');
        String ext = dot >= 0 ? name.substring(dot + 1) : "";
        if (SourceFileType.isJava(ext)) {
            return "java";
        }
        if (SourceFileType.isPython(ext)) {
            return "python";
        }
        if (SourceFileType.isCpp(ext)) {
            return "cpp";
        }
        return "other";
    }

    public static List<String> extractImports(String language, List<String> lines) {
        String lang = LanguageCryptoApiCatalog.normalizeLanguage(language);
        Set<String> imports = new LinkedHashSet<>();
        for (String line : lines) {
            String trimmed = line.trim();
            switch (lang) {
                case "java" -> {
                    Matcher matcher = JAVA_IMPORT.matcher(trimmed);
                    if (matcher.find()) {
                        imports.add(matcher.group(1));
                    }
                }
                case "python" -> {
                    Matcher from = PYTHON_FROM_IMPORT.matcher(trimmed);
                    if (from.find()) {
                        imports.add(from.group(1));
                        continue;
                    }
                    Matcher pyImport = PYTHON_IMPORT.matcher(trimmed);
                    if (pyImport.find()) {
                        for (String module : pyImport.group(1).split("\\s*,\\s*")) {
                            String name = module.trim();
                            int asIdx = name.indexOf(" as ");
                            if (asIdx > 0) {
                                name = name.substring(0, asIdx).trim();
                            }
                            imports.add(name);
                        }
                    }
                }
                case "cpp" -> {
                    Matcher include = CPP_INCLUDE.matcher(trimmed);
                    if (include.find()) {
                        imports.add(include.group(1));
                    }
                }
                default -> {
                }
            }
        }
        return new ArrayList<>(imports);
    }

    public static boolean hasLibraryEvidence(String language, List<String> imports, String sourceText,
                                             List<String> importHints) {
        if (importHints == null || importHints.isEmpty()) {
            return false;
        }
        if (imports != null) {
            for (String imported : imports) {
                if (matchesHint(imported, importHints)) {
                    return true;
                }
            }
        }
        if (sourceText == null || sourceText.isBlank()) {
            return false;
        }
        return containsImportOrFqcn(language, sourceText, importHints);
    }

    static boolean matchesHint(String imported, List<String> importHints) {
        if (imported == null) {
            return false;
        }
        String value = imported.toLowerCase(Locale.ROOT);
        for (String hint : importHints) {
            if (value.contains(hint.toLowerCase(Locale.ROOT))) {
                return true;
            }
        }
        return false;
    }

    private static boolean containsImportOrFqcn(String language, String sourceText, List<String> importHints) {
        String lang = LanguageCryptoApiCatalog.normalizeLanguage(language);
        String text = sourceText.toLowerCase(Locale.ROOT);
        for (String hint : importHints) {
            String needle = hint.toLowerCase(Locale.ROOT);
            if (!text.contains(needle)) {
                continue;
            }
            switch (lang) {
                case "java" -> {
                    if (containsIgnoreCase(sourceText, "import " + hint)
                            || containsIgnoreCase(sourceText, hint + ".")) {
                        return true;
                    }
                }
                case "python" -> {
                    if (containsIgnoreCase(sourceText, "import " + hint)
                            || containsIgnoreCase(sourceText, "from " + hint + " ")) {
                        return true;
                    }
                }
                case "cpp" -> {
                    if (containsIgnoreCase(sourceText, "#include") && text.contains(needle)) {
                        return true;
                    }
                }
                default -> {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean isIgnorableLine(String language, String line) {
        String trimmed = line.trim();
        if (trimmed.isEmpty()) {
            return true;
        }
        String lang = LanguageCryptoApiCatalog.normalizeLanguage(language);
        if ("python".equals(lang)) {
            return trimmed.startsWith("#");
        }
        return trimmed.startsWith("//") || trimmed.startsWith("*") || trimmed.startsWith("/*");
    }

    private static Pattern compileModePattern(String requiredMode) {
        if (requiredMode == null || requiredMode.isBlank()) {
            return null;
        }
        String mode = requiredMode.trim().toUpperCase(Locale.ROOT);
        if ("ANY".equals(mode) || "NONE".equals(mode) || "NOT_APPLICABLE".equals(mode)) {
            return null;
        }
        String token = mode.replace('_', '-');
        int dash = token.indexOf('-');
        if (dash > 0 && token.length() > dash + 1) {
            // AES-GCM / SM4-CBC -> GCM / CBC
            String maybeMode = token.substring(dash + 1);
            if (maybeMode.matches("[A-Z0-9]+")) {
                token = maybeMode;
            }
        }
        if (token.length() < 2) {
            return null;
        }
        return Pattern.compile("(?i)(?:/" + Pattern.quote(token) + "\\b|MODE_" + Pattern.quote(token)
                + "|\\b" + Pattern.quote(token) + "\\b)");
    }


    private static boolean containsIgnoreCase(String text, String needle) {
        return text.toLowerCase(Locale.ROOT).contains(needle.toLowerCase(Locale.ROOT));
    }
}
