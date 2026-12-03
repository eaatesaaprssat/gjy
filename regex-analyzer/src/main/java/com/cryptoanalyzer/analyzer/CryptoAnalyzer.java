package com.cryptoanalyzer.analyzer;

import com.cryptoanalyzer.analyzer.model.CryptoResult;
import com.cryptoanalyzer.analyzer.support.CodeMeta;
import com.cryptoanalyzer.analyzer.support.CppCodeHelper;
import com.cryptoanalyzer.analyzer.support.JavaAstHelper;
import com.cryptoanalyzer.analyzer.support.PythonCodeHelper;
import com.cryptoanalyzer.model.FileScanResult;
import com.cryptoanalyzer.model.ProjectScanResult;
import com.cryptoanalyzer.util.FileUtils;
import com.cryptoanalyzer.util.SourceFileType;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * 加密分析器 —— Analyzer 层主入口。
 * <p>
 * 协调 Import、API、注解、调用链、风险检测等子分析器，
 * 最终生成 {@link CryptoResult}。
 * </p>
 */
public class CryptoAnalyzer implements Analyzer {

    private static final Logger log = LoggerFactory.getLogger(CryptoAnalyzer.class);

    private final ImportAnalyzer importAnalyzer = new ImportAnalyzer();
    private final ApiAnalyzer apiAnalyzer = new ApiAnalyzer();
    private final AnnotationAnalyzer annotationAnalyzer = new AnnotationAnalyzer();
    private final CallChainAnalyzer callChainAnalyzer = new CallChainAnalyzer();
    private final RiskDetector riskDetector = new RiskDetector();
    private final RegexSupplementDetector regexSupplementDetector = new RegexSupplementDetector();

    @Override
    public String getName() {
        return "CryptoAnalyzer";
    }

    @Override
    public CryptoResult analyze(ProjectScanResult scanResult) {
        log.info("开始加密分析，项目: {}", scanResult.getProjectRoot());

        List<Path> javaFiles = collectSourceFiles(scanResult, "java");
        List<Path> cppFiles = collectSourceFiles(scanResult, "cpp");
        List<Path> pythonFiles = collectSourceFiles(scanResult, "python");

        Map<Path, List<CodeMeta.ClassMeta>> projectMeta = new HashMap<>();
        projectMeta.putAll(JavaAstHelper.parseProject(javaFiles));
        projectMeta.putAll(parseCppProject(scanResult, cppFiles));
        projectMeta.putAll(parsePythonProject(scanResult, pythonFiles));

        log.info("已解析 {} 个源码文件的 AST/结构", projectMeta.size());

        var imports = importAnalyzer.analyze(scanResult, projectMeta);
        var apiUsages = apiAnalyzer.analyze(scanResult, projectMeta);
        var annotations = annotationAnalyzer.analyze(scanResult, projectMeta);
        var callChains = callChainAnalyzer.analyze(scanResult, projectMeta);
        var risks = new ArrayList<>(riskDetector.detect(scanResult, projectMeta));
        risks.addAll(regexSupplementDetector.detect(scanResult));
        risks = new ArrayList<>(risks.stream().distinct().toList());

        CryptoResult result = new CryptoResult(
                scanResult, imports, apiUsages, annotations, callChains, risks);

        log.info("加密分析完成: {}", result);
        return result;
    }

    private List<Path> collectSourceFiles(ProjectScanResult scanResult, String language) {
        List<Path> files = new ArrayList<>();
        for (FileScanResult fileResult : scanResult.getFileResults()) {
            String extension = fileResult.getFileExtension();
            switch (language) {
                case "java" -> {
                    if (SourceFileType.isJava(extension)) {
                        files.add(fileResult.getFilePath());
                    }
                }
                case "cpp" -> {
                    if (SourceFileType.isCpp(extension)) {
                        files.add(fileResult.getFilePath());
                    }
                }
                case "python" -> {
                    if (SourceFileType.isPython(extension)) {
                        files.add(fileResult.getFilePath());
                    }
                }
                default -> { }
            }
        }
        return files;
    }

    private Map<Path, List<CodeMeta.ClassMeta>> parseCppProject(ProjectScanResult scanResult,
                                                                 List<Path> cppFiles) {
        Map<Path, List<String>> fileLines = new HashMap<>();
        for (Path file : cppFiles) {
            try {
                fileLines.put(file, FileUtils.readAllLines(file));
            } catch (IOException e) {
                log.warn("读取 C++ 文件失败: {} - {}", file, e.getMessage());
            }
        }
        return CppCodeHelper.parseProject(cppFiles, fileLines);
    }

    private Map<Path, List<CodeMeta.ClassMeta>> parsePythonProject(ProjectScanResult scanResult,
                                                                     List<Path> pythonFiles) {
        Map<Path, List<String>> fileLines = new HashMap<>();
        for (Path file : pythonFiles) {
            try {
                fileLines.put(file, FileUtils.readAllLines(file));
            } catch (IOException e) {
                log.warn("读取 Python 文件失败: {} - {}", file, e.getMessage());
            }
        }
        return PythonCodeHelper.parseProject(pythonFiles, fileLines);
    }
}
