package com.cryptoanalyzer.analyzer;

import com.cryptoanalyzer.analyzer.model.AnnotationAnalysis;
import com.cryptoanalyzer.analyzer.support.CodeMeta;
import com.cryptoanalyzer.model.ProjectScanResult;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 安全注解分析器。
 * <p>识别 Spring Security、Shiro 等框架的安全相关注解。</p>
 */
public class AnnotationAnalyzer {

    /** Spring Security 注解 */
    private static final Set<String> SPRING_SECURITY_ANNOTATIONS = Set.of(
            "PreAuthorize", "PostAuthorize", "Secured", "RolesAllowed",
            "EnableWebSecurity", "EnableGlobalMethodSecurity",
            "EnableMethodSecurity", "AuthenticationPrincipal",
            "CurrentSecurityContext", "WithMockUser"
    );

    /** 通用安全注解 */
    private static final Set<String> GENERAL_SECURITY_ANNOTATIONS = Set.of(
            "RequiresAuthentication", "RequiresPermissions", "RequiresRoles",
            "RequiresGuest", "RequiresUser", "Password", "Encrypted", "Sensitive"
    );

    /**
     * 分析项目中的安全注解。
     */
    public List<AnnotationAnalysis> analyze(ProjectScanResult scanResult,
                                            Map<Path, List<CodeMeta.ClassMeta>> projectMeta) {
        List<AnnotationAnalysis> results = new ArrayList<>();

        for (List<CodeMeta.ClassMeta> metas : projectMeta.values()) {
            for (CodeMeta.ClassMeta classMeta : metas) {
                analyzeClassAnnotations(classMeta, results);
                for (CodeMeta.MethodMeta method : classMeta.getMethods()) {
                    analyzeMethodAnnotations(classMeta, method, results);
                }
            }
        }

        return results;
    }

    private void analyzeClassAnnotations(CodeMeta.ClassMeta classMeta, List<AnnotationAnalysis> results) {
        for (String ann : classMeta.getAnnotations()) {
            addIfSecurityAnnotation(classMeta.getFilePath(), 0, ann,
                    classMeta.getClassName(), "class", results);
        }
    }

    private void analyzeMethodAnnotations(CodeMeta.ClassMeta classMeta, CodeMeta.MethodMeta method,
                                          List<AnnotationAnalysis> results) {
        for (String ann : method.getAnnotations()) {
            addIfSecurityAnnotation(classMeta.getFilePath(), method.getBeginLine(), ann,
                    classMeta.getClassName() + "." + method.getMethodName(),
                    "method", results);
        }
    }

    private void addIfSecurityAnnotation(Path filePath, int line, String annotation,
                                         String target, String elementType,
                                         List<AnnotationAnalysis> results) {
        String framework = null;
        String detail = null;

        if (SPRING_SECURITY_ANNOTATIONS.contains(annotation)) {
            framework = "Spring Security";
            detail = describeSpringSecurityAnnotation(annotation);
        } else if (GENERAL_SECURITY_ANNOTATIONS.contains(annotation)) {
            framework = annotation.startsWith("Requires") ? "Apache Shiro" : "通用安全";
            detail = "安全注解 @" + annotation;
        } else if (annotation.toLowerCase().contains("security")
                || annotation.toLowerCase().contains("auth")
                || annotation.toLowerCase().contains("permission")) {
            framework = "安全框架";
            detail = "可能的安全相关注解";
        }

        if (framework != null) {
            results.add(new AnnotationAnalysis(
                    filePath, line, annotation, target, framework, detail));
        }
    }

    private String describeSpringSecurityAnnotation(String annotation) {
        return switch (annotation) {
            case "PreAuthorize" -> "方法级权限控制，表达式如 hasRole('ADMIN')";
            case "PostAuthorize" -> "方法返回后权限校验";
            case "Secured" -> "基于角色的方法级安全";
            case "EnableWebSecurity" -> "启用 Spring Security Web 配置";
            case "EnableMethodSecurity" -> "启用方法级安全注解支持";
            case "AuthenticationPrincipal" -> "注入当前认证用户主体";
            default -> "Spring Security 安全注解";
        };
    }
}
