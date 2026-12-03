package com.cryptoanalyzer.analyzer.support;

import com.github.javaparser.JavaParser;
import com.github.javaparser.ParseResult;
import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.body.ClassOrInterfaceDeclaration;
import com.github.javaparser.ast.body.MethodDeclaration;
import com.github.javaparser.ast.expr.AnnotationExpr;
import com.github.javaparser.ast.expr.MethodCallExpr;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Java AST 解析辅助工具。
 * <p>封装 JavaParser 操作，为各 Analyzer 子模块提供统一的 AST 访问能力。</p>
 */
public final class JavaAstHelper {

    private static final Logger log = LoggerFactory.getLogger(JavaAstHelper.class);
    private static final JavaParser PARSER = new JavaParser();

    private JavaAstHelper() {
    }

    /**
     * 解析 Java 文件并提取所有类的元信息。
     */
    public static List<CodeMeta.ClassMeta> parseFile(Path filePath) {
        List<CodeMeta.ClassMeta> result = new ArrayList<>();
        ParseResult<CompilationUnit> parseResult;
        try {
            parseResult = PARSER.parse(filePath);
        } catch (IOException e) {
            log.warn("AST 解析失败: {} - {}", filePath, e.getMessage());
            return result;
        }
        if (parseResult.getResult().isEmpty()) {
            return result;
        }

        CompilationUnit cu = parseResult.getResult().get();
        String packageName = cu.getPackageDeclaration()
                .map(pd -> pd.getNameAsString())
                .orElse("");
        List<String> fileImports = cu.getImports().stream()
                .map(importDecl -> importDecl.getNameAsString())
                .toList();

        for (ClassOrInterfaceDeclaration classDecl : cu.findAll(ClassOrInterfaceDeclaration.class)) {
            if (classDecl.isInnerClass()) {
                continue;
            }

            String className = classDecl.getNameAsString();
            CodeMeta.LayerType layerType = inferLayerType(className, classDecl);
            List<String> annotations = classDecl.getAnnotations().stream()
                    .map(a -> a.getNameAsString())
                    .toList();

            List<String> fieldTypes = new ArrayList<>();
            classDecl.getFields().forEach(field ->
                    field.getVariables().forEach(v ->
                            fieldTypes.add(v.getType().asString())));

            List<CodeMeta.MethodMeta> methods = new ArrayList<>();
            for (MethodDeclaration method : classDecl.getMethods()) {
                List<String> calls = new ArrayList<>();
                method.findAll(MethodCallExpr.class).forEach(call ->
                        calls.add(call.getNameAsString()));

                List<String> methodAnnotations = method.getAnnotations().stream()
                        .map(AnnotationExpr::getNameAsString)
                        .toList();

                String bodyText = method.toString();
                int line = method.getBegin().map(p -> p.line).orElse(0);

                methods.add(new CodeMeta.MethodMeta(method.getNameAsString(), line, calls,
                        methodAnnotations, bodyText));
            }

            result.add(new CodeMeta.ClassMeta(filePath, packageName, className, layerType,
                    annotations, fieldTypes, fileImports, methods, "java"));
        }

        return result;
    }

    /**
     * 批量解析项目中所有 Java 文件。
     */
    public static Map<Path, List<CodeMeta.ClassMeta>> parseProject(List<Path> javaFiles) {
        Map<Path, List<CodeMeta.ClassMeta>> projectMeta = new HashMap<>();
        for (Path file : javaFiles) {
            List<CodeMeta.ClassMeta> metas = parseFile(file);
            if (!metas.isEmpty()) {
                projectMeta.put(file, metas);
            }
        }
        return projectMeta;
    }

    public static CodeMeta.LayerType inferLayerType(String className, ClassOrInterfaceDeclaration decl) {
        String lower = className.toLowerCase();
        List<String> annNames = decl.getAnnotations().stream()
                .map(a -> a.getNameAsString().toLowerCase())
                .toList();

        if (annNames.stream().anyMatch(a -> a.contains("restcontroller") || a.contains("controller"))
                || lower.endsWith("controller")) {
            return CodeMeta.LayerType.CONTROLLER;
        }
        if (annNames.stream().anyMatch(a -> a.contains("service"))
                || lower.endsWith("service") || lower.endsWith("serviceimpl")) {
            return CodeMeta.LayerType.SERVICE;
        }
        if (annNames.stream().anyMatch(a -> a.contains("repository") || a.contains("mapper"))
                || lower.endsWith("repository") || lower.endsWith("mapper") || lower.endsWith("dao")) {
            return CodeMeta.LayerType.REPOSITORY;
        }
        if (annNames.stream().anyMatch(a -> a.contains("configuration") || a.contains("config"))
                || lower.contains("config") || lower.contains("security")) {
            return CodeMeta.LayerType.CONFIG;
        }
        if (lower.contains("crypto") || lower.contains("encrypt") || lower.contains("cipher")
                || lower.contains("password") || lower.contains("jwt") || lower.contains("token")) {
            return CodeMeta.LayerType.CRYPTO_UTIL;
        }
        return CodeMeta.LayerType.OTHER;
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
}
