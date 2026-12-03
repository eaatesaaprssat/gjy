package com.cryptoanalyzer.scanner;

import com.cryptoanalyzer.config.ScannerConfig;
import com.cryptoanalyzer.model.CodeMatch;
import com.cryptoanalyzer.model.FileScanResult;
import com.cryptoanalyzer.model.MatchCategory;
import com.cryptoanalyzer.model.ScanContext;
import com.cryptoanalyzer.util.FileUtils;
import com.cryptoanalyzer.util.KeywordMatcher;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Python 源文件扫描器。
 * <p>
 * 识别 .py 文件中与密码、加密、哈希、凭证相关的代码，
 * 支持 import/from import、类、函数、装饰器、字符串字面量等模式匹配。
 * </p>
 */
public class PythonFileScanner {

    private static final Logger log = LoggerFactory.getLogger(PythonFileScanner.class);

    private static final Pattern IMPORT_PATTERN = Pattern.compile(
            "^\\s*(?:from\\s+([\\w.]+)\\s+import|import\\s+([\\w.]+(?:\\s*,\\s*[\\w.]+)*))"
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
    private static final Pattern HARDCODED_SECRET_PATTERN = Pattern.compile(
            "(?i)(password|secret|key|token|salt)\\s*[=:]\\s*[\"'][^\"']{6,}[\"']"
    );
    private static final Pattern PYTHON_STRING_LITERAL = Pattern.compile(
            "([\"'])(?:[^\"'\\\\]|\\\\.)*\\1"
    );

    private final ScanContext context;

    public PythonFileScanner(ScanContext context) {
        this.context = context;
    }

    public FileScanResult scan(Path filePath) {
        ScannerConfig config = context.getConfig();
        String extension = FileUtils.getExtension(filePath);
        long fileSize = FileUtils.getFileSize(filePath);

        if (fileSize > config.getMaxFileSizeBytes()) {
            log.warn("文件过大，跳过扫描: {} ({} bytes)", filePath, fileSize);
            context.incrementSkippedFile();
            return new FileScanResult(filePath, extension, List.of(), fileSize);
        }

        try {
            List<String> lines = FileUtils.readAllLines(filePath);
            List<CodeMatch> matches = scanByStructure(lines, config);
            if (matches.isEmpty()) {
                matches = scanByLines(lines, config);
            }
            matches = deduplicateMatches(matches);

            context.incrementScannedFile();
            return new FileScanResult(filePath, extension, matches, fileSize);
        } catch (IOException e) {
            log.error("读取 Python 文件失败: {}", filePath, e);
            context.incrementErrorFile();
            return new FileScanResult(filePath, extension, List.of(), fileSize,
                    true, e.getMessage());
        } catch (Exception e) {
            log.error("扫描 Python 文件异常: {}", filePath, e);
            context.incrementErrorFile();
            return new FileScanResult(filePath, extension, List.of(), fileSize,
                    true, e.getMessage());
        }
    }

    private List<CodeMatch> scanByStructure(List<String> lines, ScannerConfig config) {
        List<CodeMatch> matches = new ArrayList<>();

        for (int i = 0; i < lines.size(); i++) {
            String line = lines.get(i);
            int lineNum = i + 1;
            String trimmed = line.trim();

            if (trimmed.isEmpty() || trimmed.startsWith("#")) {
                continue;
            }

            Matcher importMatcher = IMPORT_PATTERN.matcher(line);
            if (importMatcher.find()) {
                String importPath = importMatcher.group(1) != null
                        ? importMatcher.group(1)
                        : importMatcher.group(2);
                if (importPath != null) {
                    for (String module : importPath.split("\\s*,\\s*")) {
                        for (String cryptoPattern : config.getCryptoImportPatterns()) {
                            if (module.toLowerCase().contains(cryptoPattern.toLowerCase())) {
                                matches.add(new CodeMatch(lineNum, line, cryptoPattern, MatchCategory.IMPORT));
                                break;
                            }
                        }
                    }
                }
                if (KeywordMatcher.containsPasswordKeyword(line, config)) {
                    matches.addAll(KeywordMatcher.matchLine(line, lineNum, config, MatchCategory.IMPORT));
                }
            }

            Matcher classMatcher = CLASS_PATTERN.matcher(line);
            if (classMatcher.find()) {
                String className = classMatcher.group(1);
                if (KeywordMatcher.matchesPasswordKeywordInName(className, config)) {
                    matches.add(new CodeMatch(lineNum, line, className,
                            MatchCategory.CLASS_OR_INTERFACE, className));
                }
            }

            Matcher funcMatcher = FUNCTION_PATTERN.matcher(line);
            if (funcMatcher.find()) {
                String funcName = funcMatcher.group(1);
                if (KeywordMatcher.matchesPasswordKeywordInName(funcName, config)) {
                    matches.add(new CodeMatch(lineNum, line, funcName,
                            MatchCategory.METHOD, funcName));
                }
            }

            Matcher decoratorMatcher = DECORATOR_PATTERN.matcher(line);
            if (decoratorMatcher.find()) {
                String decorator = decoratorMatcher.group(1);
                if (KeywordMatcher.matchesPasswordKeywordInName(decorator, config)
                        || isSecurityDecorator(decorator)) {
                    matches.add(new CodeMatch(lineNum, line, decorator,
                            MatchCategory.ANNOTATION, decorator));
                }
            }

            matches.addAll(detectMethodCalls(line, lineNum, config));
            matches.addAll(detectStringLiterals(line, lineNum, config));

            if (HARDCODED_SECRET_PATTERN.matcher(line).find()) {
                matches.add(new CodeMatch(lineNum, line, "hardcoded-secret",
                        MatchCategory.STRING_LITERAL, "疑似硬编码凭证"));
            }
        }

        return matches;
    }

    private List<CodeMatch> scanByLines(List<String> lines, ScannerConfig config) {
        List<CodeMatch> matches = new ArrayList<>();

        for (int i = 0; i < lines.size(); i++) {
            String line = lines.get(i);
            int lineNum = i + 1;
            String trimmed = line.trim();

            if (trimmed.isEmpty()) {
                continue;
            }

            MatchCategory category = inferCategoryFromLine(trimmed);
            matches.addAll(KeywordMatcher.matchLine(line, lineNum, config, category));

            if (trimmed.startsWith("import ") || trimmed.startsWith("from ")) {
                matches.addAll(KeywordMatcher.matchPythonImports(List.of(line), config));
            }

            if (HARDCODED_SECRET_PATTERN.matcher(line).find()) {
                matches.add(new CodeMatch(lineNum, line, "hardcoded-secret",
                        MatchCategory.STRING_LITERAL, "疑似硬编码凭证"));
            }
        }

        return matches;
    }

    private List<CodeMatch> detectMethodCalls(String line, int lineNum, ScannerConfig config) {
        List<CodeMatch> matches = new ArrayList<>();
        Pattern callPattern = Pattern.compile("\\b([A-Za-z_]\\w*)\\s*\\(");
        Matcher matcher = callPattern.matcher(line);
        while (matcher.find()) {
            String callName = matcher.group(1);
            if (isLikelyKeyword(callName)) {
                continue;
            }
            if (KeywordMatcher.matchesPasswordKeywordInName(callName, config)) {
                matches.add(new CodeMatch(lineNum, line, callName,
                        MatchCategory.METHOD_CALL, callName + "()"));
            }
        }
        return matches;
    }

    private List<CodeMatch> detectStringLiterals(String line, int lineNum, ScannerConfig config) {
        List<CodeMatch> matches = new ArrayList<>();
        Matcher matcher = PYTHON_STRING_LITERAL.matcher(line);
        while (matcher.find()) {
            String literal = matcher.group();
            if (KeywordMatcher.containsPasswordKeyword(literal, config)
                    || HARDCODED_SECRET_PATTERN.matcher(line).find()) {
                matches.add(new CodeMatch(lineNum, line, literal,
                        MatchCategory.STRING_LITERAL, "字符串字面量"));
            }
        }
        return matches;
    }

    private MatchCategory inferCategoryFromLine(String trimmed) {
        if (trimmed.startsWith("import ") || trimmed.startsWith("from ")) {
            return MatchCategory.IMPORT;
        }
        if (trimmed.startsWith("@")) {
            return MatchCategory.ANNOTATION;
        }
        if (trimmed.startsWith("class ")) {
            return MatchCategory.CLASS_OR_INTERFACE;
        }
        if (trimmed.startsWith("def ")) {
            return MatchCategory.METHOD;
        }
        return MatchCategory.KEYWORD;
    }

    private static boolean isSecurityDecorator(String decorator) {
        String lower = decorator.toLowerCase();
        return lower.contains("login") || lower.contains("auth")
                || lower.contains("permission") || lower.contains("route")
                || lower.contains("require");
    }

    private static boolean isLikelyKeyword(String name) {
        return switch (name) {
            case "if", "for", "while", "def", "class", "return", "import", "from", "with", "try" -> true;
            default -> false;
        };
    }

    private List<CodeMatch> deduplicateMatches(List<CodeMatch> matches) {
        Set<CodeMatch> unique = new LinkedHashSet<>(matches);
        return new ArrayList<>(unique);
    }
}
