package com.cryptoanalyzer.analyzer;

import com.cryptoanalyzer.analyzer.model.ApiUsageAnalysis;
import com.cryptoanalyzer.analyzer.support.CodeMeta;
import com.cryptoanalyzer.analyzer.support.LanguageCryptoApiDetector;
import com.cryptoanalyzer.model.ProjectScanResult;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * 加密 API 使用分析器。
 * <p>
 * 按语言识别真实调用：必须引入对应加密库，并以该库的 API 形态调用算法。
 * 例如 Java {@code import javax.crypto.Cipher} 后 {@code Cipher.getInstance("DES")}，
 * Python {@code from Crypto.Cipher import DES} 后 {@code DES.new(...)}。
 * 不会因为源码中出现 {@code des} 字母子串就判定为 DES。
 * </p>
 */
public class ApiAnalyzer {

    /**
     * 基于 AST/结构信息和语言签名分析 API 使用。
     */
    public List<ApiUsageAnalysis> analyze(ProjectScanResult scanResult,
                                          Map<Path, List<CodeMeta.ClassMeta>> projectMeta) {
        List<ApiUsageAnalysis> results = new ArrayList<>();

        for (Map.Entry<Path, List<CodeMeta.ClassMeta>> entry : projectMeta.entrySet()) {
            for (CodeMeta.ClassMeta classMeta : entry.getValue()) {
                for (CodeMeta.MethodMeta method : classMeta.getMethods()) {
                    detectApiInMethod(classMeta, method, results);
                }
            }
        }

        return results;
    }

    private void detectApiInMethod(CodeMeta.ClassMeta classMeta, CodeMeta.MethodMeta method,
                                   List<ApiUsageAnalysis> results) {
        String body = method.getBodyText();
        for (LanguageCryptoApiDetector.Detection detection
                : LanguageCryptoApiDetector.detect(classMeta, method)) {
            results.add(new ApiUsageAnalysis(
                    classMeta.getFilePath(),
                    method.getBeginLine(),
                    detection.apiName(),
                    truncate(body, 120),
                    detection.algorithm(),
                    classMeta.getClassName(),
                    method.getMethodName()
            ));
        }
    }

    private String truncate(String text, int max) {
        if (text == null) {
            return "";
        }
        String oneLine = text.replaceAll("\\s+", " ");
        return oneLine.length() <= max ? oneLine : oneLine.substring(0, max - 3) + "...";
    }
}
