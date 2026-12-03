package com.cryptoanalyzer.analyzer.support;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Python 源码结构解析辅助工具。
 * <p>基于正则与缩进启发式规则提取类、函数、import 等信息，供 Analyzer 层使用。</p>
 */
public final class PythonCodeHelper {

    private static final Logger log = LoggerFactory.getLogger(PythonCodeHelper.class);

    private static final Pattern IMPORT_FROM_PATTERN = Pattern.compile(
            "^\\s*from\\s+([\\w.]+)\\s+import"
    );
    private static final Pattern IMPORT_PATTERN = Pattern.compile(
            "^\\s*import\\s+([\\w.]+(?:\\s*,\\s*[\\w.]+)*)"
    );
    private static final Pattern CLASS_PATTERN = Pattern.compile(
            "^\\s*class\\s+([A-Za-z_]\\w*)"
    );
    private static final Pattern FUNCTION_PATTERN = Pattern.compile(
            "^\\s*def\\s+([A-Za-z_]\\w*)\\s*\\("
    );
    private static final Pattern DECORATOR_PATTERN = Pattern.compile(
            "^\\s*@([\\w.]+)"
    );
    private static final Pattern METHOD_CALL_PATTERN = Pattern.compile(
            "\\b([A-Za-z_]\\w*)\\s*\\("
    );

    private PythonCodeHelper() {
    }

    public static List<CodeMeta.ClassMeta> parseFile(Path filePath, List<String> lines) {
        List<CodeMeta.ClassMeta> result = new ArrayList<>();
        List<String> imports = extractImports(lines);
        List<ParsedClass> parsedClasses = extractClasses(lines);

        if (parsedClasses.isEmpty()) {
            List<CodeMeta.MethodMeta> moduleFunctions = extractModuleFunctions(lines);
            if (!moduleFunctions.isEmpty()) {
                result.add(new CodeMeta.ClassMeta(
                        filePath, "", "Module", CodeMeta.LayerType.OTHER,
                        List.of(), List.of(), imports, moduleFunctions, "python"));
            }
            return result;
        }

        for (ParsedClass parsedClass : parsedClasses) {
            CodeMeta.LayerType layerType = inferLayerType(parsedClass.name(), parsedClass.decorators());
            result.add(new CodeMeta.ClassMeta(
                    filePath,
                    "",
                    parsedClass.name(),
                    layerType,
                    parsedClass.decorators(),
                    parsedClass.fieldTypes(),
                    imports,
                    parsedClass.methods(),
                    "python"
            ));
        }

        return result;
    }

    public static Map<Path, List<CodeMeta.ClassMeta>> parseProject(List<Path> pythonFiles,
                                                                    Map<Path, List<String>> fileLines) {
        Map<Path, List<CodeMeta.ClassMeta>> projectMeta = new HashMap<>();
        for (Path file : pythonFiles) {
            List<String> lines = fileLines.get(file);
            if (lines == null) {
                continue;
            }
            List<CodeMeta.ClassMeta> metas = parseFile(file, lines);
            if (!metas.isEmpty()) {
                projectMeta.put(file, metas);
            }
        }
        return projectMeta;
    }

    public static Optional<CodeMeta.ClassMeta> findClassByName(Map<Path, List<CodeMeta.ClassMeta>> projectMeta,
                                                                String simpleClassName) {
        for (List<CodeMeta.ClassMeta> metas : projectMeta.values()) {
            for (CodeMeta.ClassMeta meta : metas) {
                if (meta.getClassName().equalsIgnoreCase(simpleClassName)
                        || meta.getClassName().equalsIgnoreCase(simpleClassName.replace("Impl", ""))) {
                    return Optional.of(meta);
                }
            }
        }
        return Optional.empty();
    }

    public static List<CodeMeta.ClassMeta> findServices(Map<Path, List<CodeMeta.ClassMeta>> projectMeta) {
        List<CodeMeta.ClassMeta> services = new ArrayList<>();
        for (List<CodeMeta.ClassMeta> metas : projectMeta.values()) {
            for (CodeMeta.ClassMeta meta : metas) {
                if (meta.getLayerType() == CodeMeta.LayerType.SERVICE
                        || meta.getLayerType() == CodeMeta.LayerType.CRYPTO_UTIL) {
                    services.add(meta);
                }
            }
        }
        return services;
    }

    public static List<CodeMeta.ClassMeta> findControllers(Map<Path, List<CodeMeta.ClassMeta>> projectMeta) {
        List<CodeMeta.ClassMeta> controllers = new ArrayList<>();
        for (List<CodeMeta.ClassMeta> metas : projectMeta.values()) {
            for (CodeMeta.ClassMeta meta : metas) {
                if (meta.getLayerType() == CodeMeta.LayerType.CONTROLLER) {
                    controllers.add(meta);
                }
            }
        }
        return controllers;
    }

    private static List<String> extractImports(List<String> lines) {
        Set<String> imports = new LinkedHashSet<>();
        for (String line : lines) {
            String trimmed = line.trim();
            if (trimmed.startsWith("#")) {
                continue;
            }
            Matcher fromMatcher = IMPORT_FROM_PATTERN.matcher(line);
            if (fromMatcher.find()) {
                imports.add(fromMatcher.group(1));
                continue;
            }
            Matcher importMatcher = IMPORT_PATTERN.matcher(line);
            if (importMatcher.find()) {
                for (String module : importMatcher.group(1).split("\\s*,\\s*")) {
                    imports.add(module.trim());
                }
            }
        }
        return new ArrayList<>(imports);
    }

    private static List<ParsedClass> extractClasses(List<String> lines) {
        List<ParsedClass> classes = new ArrayList<>();
        String currentClass = null;
        int currentClassLine = 0;
        int classIndent = -1;
        List<String> currentDecorators = new ArrayList<>();
        List<String> pendingDecorators = new ArrayList<>();
        List<String> currentFields = new ArrayList<>();
        List<CodeMeta.MethodMeta> currentMethods = new ArrayList<>();

        for (int i = 0; i < lines.size(); i++) {
            String line = lines.get(i);
            int lineNum = i + 1;
            String trimmed = line.trim();

            if (trimmed.isEmpty() || trimmed.startsWith("#")) {
                continue;
            }

            int indent = countIndent(line);

            Matcher decoratorMatcher = DECORATOR_PATTERN.matcher(line);
            if (decoratorMatcher.find()) {
                pendingDecorators.add(decoratorMatcher.group(1));
                continue;
            }

            Matcher classMatcher = CLASS_PATTERN.matcher(line);
            if (classMatcher.find()) {
                if (currentClass != null) {
                    classes.add(new ParsedClass(
                            currentClass, currentClassLine, currentDecorators,
                            currentFields, currentMethods));
                }
                currentClass = classMatcher.group(1);
                currentClassLine = lineNum;
                classIndent = indent;
                currentDecorators = new ArrayList<>(pendingDecorators);
                pendingDecorators.clear();
                currentFields = new ArrayList<>();
                currentMethods = new ArrayList<>();
                continue;
            }

            pendingDecorators.clear();

            if (currentClass != null && indent <= classIndent && !trimmed.startsWith("def ")
                    && !trimmed.startsWith("@")) {
                classes.add(new ParsedClass(
                        currentClass, currentClassLine, currentDecorators,
                        currentFields, currentMethods));
                currentClass = null;
                classIndent = -1;
                currentDecorators = new ArrayList<>();
                currentFields = new ArrayList<>();
                currentMethods = new ArrayList<>();
            }

            if (currentClass != null) {
                Matcher funcMatcher = FUNCTION_PATTERN.matcher(line);
                if (funcMatcher.find() && indent > classIndent) {
                    String methodName = funcMatcher.group(1);
                    String body = extractFunctionBody(lines, i);
                    currentMethods.add(new CodeMeta.MethodMeta(
                            methodName,
                            lineNum,
                            extractMethodCalls(body),
                            List.of(),
                            body
                    ));
                } else if (line.contains("=") && !line.contains("==")
                        && indent > classIndent && !trimmed.startsWith("def ")) {
                    currentFields.add(trimmed.split("=")[0].trim());
                }
            }
        }

        if (currentClass != null) {
            classes.add(new ParsedClass(
                    currentClass, currentClassLine, currentDecorators,
                    currentFields, currentMethods));
        }

        return classes;
    }

    private static List<CodeMeta.MethodMeta> extractModuleFunctions(List<String> lines) {
        List<CodeMeta.MethodMeta> methods = new ArrayList<>();
        for (int i = 0; i < lines.size(); i++) {
            String line = lines.get(i);
            Matcher funcMatcher = FUNCTION_PATTERN.matcher(line);
            if (funcMatcher.find() && countIndent(line) == 0) {
                String methodName = funcMatcher.group(1);
                String body = extractFunctionBody(lines, i);
                methods.add(new CodeMeta.MethodMeta(
                        methodName,
                        i + 1,
                        extractMethodCalls(body),
                        List.of(),
                        body
                ));
            }
        }
        return methods;
    }

    private static String extractFunctionBody(List<String> lines, int defLineIndex) {
        StringBuilder body = new StringBuilder(lines.get(defLineIndex));
        int baseIndent = countIndent(lines.get(defLineIndex));
        for (int i = defLineIndex + 1; i < lines.size(); i++) {
            String line = lines.get(i);
            if (line.trim().isEmpty()) {
                body.append(' ').append(line);
                continue;
            }
            int indent = countIndent(line);
            if (indent <= baseIndent) {
                break;
            }
            body.append(' ').append(line);
        }
        return body.toString();
    }

    private static List<String> extractMethodCalls(String body) {
        Set<String> calls = new LinkedHashSet<>();
        Matcher matcher = METHOD_CALL_PATTERN.matcher(body);
        while (matcher.find()) {
            String call = matcher.group(1);
            if (!isLikelyKeyword(call)) {
                calls.add(call);
            }
        }
        return new ArrayList<>(calls);
    }

    private static int countIndent(String line) {
        int count = 0;
        for (char ch : line.toCharArray()) {
            if (ch == ' ') {
                count++;
            } else if (ch == '\t') {
                count += 4;
            } else {
                break;
            }
        }
        return count;
    }

    private static CodeMeta.LayerType inferLayerType(String className, List<String> decorators) {
        String lower = className.toLowerCase();
        List<String> decLower = decorators.stream().map(String::toLowerCase).toList();

        if (decLower.stream().anyMatch(d -> d.contains("route") || d.contains("api_view")
                || d.contains("blueprint") || d.contains("get") || d.contains("post"))) {
            return CodeMeta.LayerType.CONTROLLER;
        }
        if (lower.contains("view") || lower.contains("controller") || lower.contains("handler")
                || lower.endsWith("api") || lower.contains("endpoint") || lower.contains("resource")) {
            return CodeMeta.LayerType.CONTROLLER;
        }
        if (lower.endsWith("service") || lower.contains("service")) {
            return CodeMeta.LayerType.SERVICE;
        }
        if (lower.contains("repository") || lower.contains("dao") || lower.contains("model")) {
            return CodeMeta.LayerType.REPOSITORY;
        }
        if (lower.contains("config") || lower.contains("settings") || lower.contains("security")) {
            return CodeMeta.LayerType.CONFIG;
        }
        if (lower.contains("crypto") || lower.contains("encrypt") || lower.contains("cipher")
                || lower.contains("password") || lower.contains("jwt") || lower.contains("token")
                || lower.contains("hash")) {
            return CodeMeta.LayerType.CRYPTO_UTIL;
        }
        return CodeMeta.LayerType.OTHER;
    }

    private static boolean isLikelyKeyword(String name) {
        return switch (name) {
            case "if", "for", "while", "def", "class", "return", "import", "from", "with", "try", "print" -> true;
            default -> false;
        };
    }

    private record ParsedClass(String name, int beginLine, List<String> decorators,
                               List<String> fieldTypes, List<CodeMeta.MethodMeta> methods) {
    }
}
