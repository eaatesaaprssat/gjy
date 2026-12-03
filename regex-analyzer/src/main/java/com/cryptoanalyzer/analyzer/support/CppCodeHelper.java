package com.cryptoanalyzer.analyzer.support;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * C/C++ 源码结构解析辅助工具。
 * <p>基于正则与启发式规则提取类、函数、#include 等信息，供 Analyzer 层使用。</p>
 */
public final class CppCodeHelper {

    private static final Logger log = LoggerFactory.getLogger(CppCodeHelper.class);

    private static final Pattern INCLUDE_PATTERN = Pattern.compile(
            "#\\s*include\\s+[<\"]([^\">]+)[\">]"
    );
    private static final Pattern NAMESPACE_PATTERN = Pattern.compile(
            "\\bnamespace\\s+([A-Za-z_]\\w*)"
    );
    private static final Pattern CLASS_PATTERN = Pattern.compile(
            "\\b(class|struct)\\s+([A-Za-z_]\\w*)"
    );
    private static final Pattern FIELD_PATTERN = Pattern.compile(
            "\\b([A-Za-z_:][\\w:<>,\\s*&]*?)\\s+([A-Za-z_]\\w*)\\s*(=|;|\\()"
    );
    private static final Pattern FUNCTION_PATTERN = Pattern.compile(
            "(?:^|[;{}])\\s*(?:virtual\\s+|static\\s+|inline\\s+|explicit\\s+)*"
                    + "([A-Za-z_:][\\w:<>,\\s*&]*?)\\s+([A-Za-z_]\\w*)\\s*\\([^;]*\\)\\s*(?:const\\s*)?\\{"
    );
    private static final Pattern QUALIFIED_METHOD_PATTERN = Pattern.compile(
            "\\b([A-Za-z_]\\w*)::([A-Za-z_]\\w*)\\s*\\([^;]*\\)\\s*(?:const\\s*)?\\{"
    );
    private static final Pattern METHOD_CALL_PATTERN = Pattern.compile(
            "\\b([A-Za-z_]\\w*)\\s*\\("
    );
    private static final Pattern BLOCK_COMMENT_START = Pattern.compile("/\\*");
    private static final Pattern BLOCK_COMMENT_END = Pattern.compile("\\*/");

    private CppCodeHelper() {
    }

    public static List<CodeMeta.ClassMeta> parseFile(Path filePath, List<String> lines) {
        List<CodeMeta.ClassMeta> result = new ArrayList<>();
        String namespace = extractNamespace(lines);
        List<String> includes = extractIncludes(lines);
        List<ParsedClass> parsedClasses = extractClasses(lines);

        if (parsedClasses.isEmpty()) {
            parsedClasses.add(new ParsedClass("Global", 1, List.of(), List.of()));
        }

        for (ParsedClass parsedClass : parsedClasses) {
            CodeMeta.LayerType layerType = inferLayerType(parsedClass.name(), parsedClass.annotations());
            result.add(new CodeMeta.ClassMeta(
                    filePath,
                    namespace,
                    parsedClass.name(),
                    layerType,
                    parsedClass.annotations(),
                    parsedClass.fieldTypes(),
                    includes,
                    parsedClass.methods(),
                    "cpp"
            ));
        }

        return result;
    }

    public static Map<Path, List<CodeMeta.ClassMeta>> parseProject(List<Path> cppFiles,
                                                                    Map<Path, List<String>> fileLines) {
        Map<Path, List<CodeMeta.ClassMeta>> projectMeta = new HashMap<>();
        for (Path file : cppFiles) {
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

    private static String extractNamespace(List<String> lines) {
        for (String line : lines) {
            Matcher matcher = NAMESPACE_PATTERN.matcher(line);
            if (matcher.find()) {
                return matcher.group(1);
            }
        }
        return "";
    }

    private static List<String> extractIncludes(List<String> lines) {
        Set<String> includes = new LinkedHashSet<>();
        for (String line : lines) {
            Matcher matcher = INCLUDE_PATTERN.matcher(line);
            if (matcher.find()) {
                includes.add(matcher.group(1));
            }
        }
        return new ArrayList<>(includes);
    }

    private static List<ParsedClass> extractClasses(List<String> lines) {
        List<ParsedClass> classes = new ArrayList<>();
        List<String> strippedLines = stripComments(lines);
        String currentClass = null;
        int currentClassLine = 0;
        List<String> currentFields = new ArrayList<>();
        List<CodeMeta.MethodMeta> currentMethods = new ArrayList<>();
        List<String> currentAnnotations = new ArrayList<>();
        int braceDepth = 0;
        int classBraceStart = -1;
        StringBuilder currentBody = new StringBuilder();
        String currentMethodName = null;
        int currentMethodLine = 0;

        for (int i = 0; i < strippedLines.size(); i++) {
            String line = strippedLines.get(i);
            int lineNum = i + 1;

            Matcher classMatcher = CLASS_PATTERN.matcher(line);
            if (classMatcher.find() && currentClass == null) {
                currentClass = classMatcher.group(2);
                currentClassLine = lineNum;
                currentAnnotations = extractAnnotations(line);
            }

            Matcher fieldMatcher = FIELD_PATTERN.matcher(line);
            if (fieldMatcher.find() && currentClass != null && !line.contains("(")) {
                currentFields.add(fieldMatcher.group(1).trim());
            }

            Matcher functionMatcher = FUNCTION_PATTERN.matcher(line);
            if (functionMatcher.find()) {
                currentMethodName = functionMatcher.group(2);
                currentMethodLine = lineNum;
                currentBody = new StringBuilder(line);
            } else if (currentMethodName != null) {
                currentBody.append(' ').append(line);
            }

            for (int j = 0; j < line.length(); j++) {
                char ch = line.charAt(j);
                if (ch == '{') {
                    braceDepth++;
                    if (currentClass != null && classBraceStart < 0) {
                        classBraceStart = braceDepth;
                    }
                } else if (ch == '}') {
                    if (currentMethodName != null && currentBody.length() > 0) {
                        String bodyText = currentBody.toString();
                        currentMethods.add(new CodeMeta.MethodMeta(
                                currentMethodName,
                                currentMethodLine,
                                extractMethodCalls(bodyText),
                                List.of(),
                                bodyText
                        ));
                        currentMethodName = null;
                        currentBody = new StringBuilder();
                    }
                    braceDepth--;
                    if (currentClass != null && classBraceStart >= 0 && braceDepth < classBraceStart) {
                        classes.add(new ParsedClass(
                                currentClass,
                                currentClassLine,
                                new ArrayList<>(currentAnnotations),
                                new ArrayList<>(currentFields),
                                new ArrayList<>(currentMethods)
                        ));
                        currentClass = null;
                        currentFields.clear();
                        currentMethods.clear();
                        currentAnnotations.clear();
                        classBraceStart = -1;
                    }
                }
            }
        }

        if (currentClass != null) {
            classes.add(new ParsedClass(
                    currentClass, currentClassLine, currentAnnotations, currentFields, currentMethods));
        }

        mergeQualifiedClassMethods(classes, strippedLines);

        if (classes.isEmpty()) {
            List<CodeMeta.MethodMeta> globalMethods = extractGlobalFunctions(strippedLines);
            if (!globalMethods.isEmpty()) {
                classes.add(new ParsedClass("Global", 1, List.of(), List.of(), globalMethods));
            }
        } else {
            for (ParsedClass parsedClass : classes) {
                if (parsedClass.methods().isEmpty()) {
                    List<CodeMeta.MethodMeta> classMethods = extractMethodsForClass(strippedLines, parsedClass.name());
                    if (!classMethods.isEmpty()) {
                        classes.set(classes.indexOf(parsedClass), new ParsedClass(
                                parsedClass.name(),
                                parsedClass.beginLine(),
                                parsedClass.annotations(),
                                parsedClass.fieldTypes(),
                                classMethods
                        ));
                    }
                }
            }
            mergeStandaloneGlobalFunctions(classes, strippedLines);
        }

        return classes;
    }

    private static void mergeQualifiedClassMethods(List<ParsedClass> classes, List<String> lines) {
        Map<String, List<CodeMeta.MethodMeta>> byClass = extractQualifiedMethodsWithBodies(lines);
        if (byClass.isEmpty()) {
            return;
        }
        Map<String, Integer> classIndex = new HashMap<>();
        for (int i = 0; i < classes.size(); i++) {
            classIndex.put(classes.get(i).name(), i);
        }
        for (Map.Entry<String, List<CodeMeta.MethodMeta>> entry : byClass.entrySet()) {
            String className = entry.getKey();
            List<CodeMeta.MethodMeta> methods = entry.getValue();
            Integer index = classIndex.get(className);
            if (index != null) {
                ParsedClass existing = classes.get(index);
                ParsedClass merged = new ParsedClass(
                        existing.name(),
                        existing.beginLine(),
                        existing.annotations(),
                        existing.fieldTypes(),
                        mergeMethods(existing.methods(), methods)
                );
                classes.set(index, merged);
            } else {
                int beginLine = methods.get(0).getBeginLine();
                classes.add(new ParsedClass(className, beginLine, List.of(), List.of(), methods));
                classIndex.put(className, classes.size() - 1);
            }
        }
    }

    private static void mergeStandaloneGlobalFunctions(List<ParsedClass> classes, List<String> lines) {
        List<CodeMeta.MethodMeta> globals = extractStandaloneGlobalFunctionsWithBodies(lines);
        if (globals.isEmpty()) {
            return;
        }
        for (int i = 0; i < classes.size(); i++) {
            if ("Global".equals(classes.get(i).name())) {
                ParsedClass existing = classes.get(i);
                classes.set(i, new ParsedClass(
                        existing.name(),
                        existing.beginLine(),
                        existing.annotations(),
                        existing.fieldTypes(),
                        mergeMethods(existing.methods(), globals)
                ));
                return;
            }
        }
        classes.add(new ParsedClass("Global", globals.get(0).getBeginLine(), List.of(), List.of(), globals));
    }

    private static List<CodeMeta.MethodMeta> mergeMethods(List<CodeMeta.MethodMeta> existing,
                                                          List<CodeMeta.MethodMeta> additional) {
        List<CodeMeta.MethodMeta> merged = new ArrayList<>(existing);
        Set<String> seen = new LinkedHashSet<>();
        for (CodeMeta.MethodMeta method : existing) {
            seen.add(method.getMethodName() + "@" + method.getBeginLine());
        }
        for (CodeMeta.MethodMeta method : additional) {
            String key = method.getMethodName() + "@" + method.getBeginLine();
            if (seen.add(key)) {
                merged.add(method);
            }
        }
        return merged;
    }

    private static Map<String, List<CodeMeta.MethodMeta>> extractQualifiedMethodsWithBodies(List<String> lines) {
        Map<String, List<CodeMeta.MethodMeta>> result = new LinkedHashMap<>();
        Pattern definitionPattern = Pattern.compile(
                "\\b([A-Za-z_]\\w*)::([A-Za-z_]\\w*)\\s*\\([^;]*\\)\\s*(?:const\\s*)?\\{"
        );
        for (int i = 0; i < lines.size(); i++) {
            Matcher matcher = definitionPattern.matcher(lines.get(i));
            if (!matcher.find()) {
                continue;
            }
            String className = matcher.group(1);
            String methodName = matcher.group(2);
            String body = extractMethodBody(lines, i);
            result.computeIfAbsent(className, key -> new ArrayList<>()).add(new CodeMeta.MethodMeta(
                    methodName,
                    i + 1,
                    extractMethodCalls(body),
                    List.of(),
                    body
            ));
            i = findMethodBodyEndLine(lines, i);
        }
        return result;
    }

    private static List<CodeMeta.MethodMeta> extractStandaloneGlobalFunctionsWithBodies(List<String> lines) {
        List<CodeMeta.MethodMeta> methods = new ArrayList<>();
        Pattern definitionPattern = Pattern.compile(
                "^\\s*(?:virtual\\s+|static\\s+|inline\\s+|explicit\\s+)*"
                        + "([A-Za-z_:][\\w:<>,\\s*&]*?)\\s+([A-Za-z_]\\w*)\\s*\\([^;]*\\)\\s*(?:const\\s*)?\\{"
        );
        for (int i = 0; i < lines.size(); i++) {
            String line = lines.get(i);
            if (line.contains("::") || line.contains("class ") || line.contains("struct ")) {
                continue;
            }
            Matcher matcher = definitionPattern.matcher(line);
            if (!matcher.find()) {
                continue;
            }
            String methodName = matcher.group(2);
            if (isLikelyKeyword(methodName)) {
                continue;
            }
            String body = extractMethodBody(lines, i);
            methods.add(new CodeMeta.MethodMeta(
                    methodName,
                    i + 1,
                    extractMethodCalls(body),
                    List.of(),
                    body
            ));
            i = findMethodBodyEndLine(lines, i);
        }
        return methods;
    }

    private static String extractMethodBody(List<String> lines, int startLineIndex) {
        StringBuilder body = new StringBuilder(lines.get(startLineIndex));
        int depth = braceDepthDelta(lines.get(startLineIndex));
        int lineIndex = startLineIndex;
        while (depth > 0 && ++lineIndex < lines.size()) {
            body.append(' ').append(lines.get(lineIndex));
            depth += braceDepthDelta(lines.get(lineIndex));
        }
        return body.toString();
    }

    private static int findMethodBodyEndLine(List<String> lines, int startLineIndex) {
        int depth = braceDepthDelta(lines.get(startLineIndex));
        int lineIndex = startLineIndex;
        while (depth > 0 && ++lineIndex < lines.size()) {
            depth += braceDepthDelta(lines.get(lineIndex));
        }
        return lineIndex;
    }

    private static int braceDepthDelta(String line) {
        int delta = 0;
        for (int i = 0; i < line.length(); i++) {
            char ch = line.charAt(i);
            if (ch == '{') {
                delta++;
            } else if (ch == '}') {
                delta--;
            }
        }
        return delta;
    }

    private static List<CodeMeta.MethodMeta> extractGlobalFunctions(List<String> lines) {
        List<CodeMeta.MethodMeta> methods = new ArrayList<>();
        for (int i = 0; i < lines.size(); i++) {
            String line = lines.get(i);
            Matcher qualifiedMatcher = QUALIFIED_METHOD_PATTERN.matcher(line);
            if (qualifiedMatcher.find()) {
                methods.add(new CodeMeta.MethodMeta(
                        qualifiedMatcher.group(2),
                        i + 1,
                        extractMethodCalls(line),
                        List.of(),
                        line
                ));
                continue;
            }
            Matcher matcher = FUNCTION_PATTERN.matcher(line);
            if (matcher.find()) {
                methods.add(new CodeMeta.MethodMeta(
                        matcher.group(2),
                        i + 1,
                        extractMethodCalls(line),
                        List.of(),
                        line
                ));
            }
        }
        return methods;
    }

    private static List<CodeMeta.MethodMeta> extractMethodsForClass(List<String> lines, String className) {
        List<CodeMeta.MethodMeta> methods = new ArrayList<>();
        Pattern classMethodPattern = Pattern.compile(
                "\\b" + Pattern.quote(className) + "::([A-Za-z_]\\w*)\\s*\\([^;]*\\)\\s*(?:const\\s*)?\\{"
        );
        for (int i = 0; i < lines.size(); i++) {
            String line = lines.get(i);
            Matcher matcher = classMethodPattern.matcher(line);
            if (matcher.find()) {
                methods.add(new CodeMeta.MethodMeta(
                        matcher.group(1),
                        i + 1,
                        extractMethodCalls(line),
                        List.of(),
                        line
                ));
            }
        }
        return methods;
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

    private static List<String> extractAnnotations(String line) {
        List<String> annotations = new ArrayList<>();
        Matcher matcher = Pattern.compile("\\[\\[([^\\]]+)\\]\\]").matcher(line);
        while (matcher.find()) {
            annotations.add(matcher.group(1).trim());
        }
        return annotations;
    }

    private static List<String> stripComments(List<String> lines) {
        List<String> result = new ArrayList<>();
        boolean inBlockComment = false;
        for (String line : lines) {
            String processed = line;
            if (inBlockComment) {
                Matcher endMatcher = BLOCK_COMMENT_END.matcher(processed);
                if (endMatcher.find()) {
                    processed = processed.substring(endMatcher.end());
                    inBlockComment = false;
                } else {
                    result.add("");
                    continue;
                }
            }
            int blockStart = processed.indexOf("/*");
            while (blockStart >= 0) {
                int blockEnd = processed.indexOf("*/", blockStart + 2);
                if (blockEnd >= 0) {
                    processed = processed.substring(0, blockStart) + processed.substring(blockEnd + 2);
                    blockStart = processed.indexOf("/*");
                } else {
                    processed = processed.substring(0, blockStart);
                    inBlockComment = true;
                    break;
                }
            }
            int lineComment = processed.indexOf("//");
            if (lineComment >= 0) {
                processed = processed.substring(0, lineComment);
            }
            result.add(processed);
        }
        return result;
    }

    private static CodeMeta.LayerType inferLayerType(String className, List<String> annotations) {
        String lower = className.toLowerCase();
        List<String> annLower = annotations.stream().map(String::toLowerCase).toList();

        if (lower.contains("controller") || lower.contains("handler")
                || lower.endsWith("api") || lower.contains("endpoint")) {
            return CodeMeta.LayerType.CONTROLLER;
        }
        if (lower.endsWith("service") || lower.contains("service")) {
            return CodeMeta.LayerType.SERVICE;
        }
        if (lower.contains("repository") || lower.contains("dao") || lower.contains("mapper")) {
            return CodeMeta.LayerType.REPOSITORY;
        }
        if (lower.contains("config") || lower.contains("security")
                || annLower.stream().anyMatch(a -> a.contains("config"))) {
            return CodeMeta.LayerType.CONFIG;
        }
        if (lower.contains("crypto") || lower.contains("encrypt") || lower.contains("cipher")
                || lower.contains("password") || lower.contains("jwt") || lower.contains("token")) {
            return CodeMeta.LayerType.CRYPTO_UTIL;
        }
        return CodeMeta.LayerType.OTHER;
    }

    private static boolean isLikelyKeyword(String name) {
        return switch (name) {
            case "if", "for", "while", "switch", "return", "sizeof", "catch", "class", "struct" -> true;
            default -> false;
        };
    }

    private record ParsedClass(String name, int beginLine, List<String> annotations,
                               List<String> fieldTypes, List<CodeMeta.MethodMeta> methods) {
        ParsedClass(String name, int beginLine, List<String> annotations, List<String> fieldTypes) {
            this(name, beginLine, annotations, fieldTypes, List.of());
        }
    }
}
