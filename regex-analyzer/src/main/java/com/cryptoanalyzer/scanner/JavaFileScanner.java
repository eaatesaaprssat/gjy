package com.cryptoanalyzer.scanner;

import com.cryptoanalyzer.config.ScannerConfig;
import com.cryptoanalyzer.model.CodeMatch;
import com.cryptoanalyzer.model.FileScanResult;
import com.cryptoanalyzer.model.MatchCategory;
import com.cryptoanalyzer.model.ScanContext;
import com.cryptoanalyzer.util.FileUtils;
import com.cryptoanalyzer.util.KeywordMatcher;
import com.github.javaparser.JavaParser;
import com.github.javaparser.ParseResult;
import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.body.ClassOrInterfaceDeclaration;
import com.github.javaparser.ast.body.FieldDeclaration;
import com.github.javaparser.ast.body.MethodDeclaration;
import com.github.javaparser.ast.body.VariableDeclarator;
import com.github.javaparser.ast.expr.AnnotationExpr;
import com.github.javaparser.ast.expr.MethodCallExpr;
import com.github.javaparser.ast.expr.StringLiteralExpr;
import com.github.javaparser.ast.ImportDeclaration;
import com.github.javaparser.ast.visitor.VoidVisitorAdapter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Java 源文件扫描器。
 * <p>
 * 负责扫描单个 {@code .java} 文件，识别与密码、加密、哈希、凭证相关的代码。
 * 支持两种扫描模式：
 * <ul>
 *   <li><b>AST 模式</b>（默认）：基于 JavaParser 解析抽象语法树，精确识别
 *       类名、方法名、字段名、注解、方法调用、字符串字面量等</li>
 *   <li><b>行级模式</b>：基于关键字正则匹配，作为 AST 解析失败时的降级方案</li>
 * </ul>
 * </p>
 * <p>
 * 典型使用场景：扫描 JeecgBoot/RuoYi 中的 {@code SysUserService}、
 * {@code PasswordEncoder} 配置类、Shiro 加密工具类等。
 * </p>
 */
public class JavaFileScanner {

    private static final Logger log = LoggerFactory.getLogger(JavaFileScanner.class);

    /** 硬编码密码可疑模式：变量赋值为长字符串且含 password/secret 关键字 */
    private static final Pattern HARDCODED_SECRET_PATTERN = Pattern.compile(
            "(?i)(password|secret|key|token|salt)\\s*[=:]\\s*[\"'][^\"']{6,}[\"']"
    );

    private final ScanContext context;
    private final JavaParser javaParser;

    /**
     * 构造 Java 文件扫描器。
     *
     * @param context 扫描上下文，包含配置与统计信息
     */
    public JavaFileScanner(ScanContext context) {
        this.context = context;
        this.javaParser = new JavaParser();
    }

    /**
     * 扫描指定的 Java 源文件。
     *
     * @param filePath Java 文件路径
     * @return 该文件的扫描结果，包含所有密码相关的代码匹配项
     */
    public FileScanResult scan(Path filePath) {
        ScannerConfig config = context.getConfig();
        long fileSize = FileUtils.getFileSize(filePath);

        // 文件过大则跳过
        if (fileSize > config.getMaxFileSizeBytes()) {
            log.warn("文件过大，跳过扫描: {} ({} bytes)", filePath, fileSize);
            context.incrementSkippedFile();
            return new FileScanResult(filePath, "java", List.of(), fileSize);
        }

        try {
            List<String> lines = FileUtils.readAllLines(filePath);
            List<CodeMatch> matches;

            if (config.isEnableAstScan()) {
                matches = scanWithAst(filePath, lines);
                // AST 未产生结果时，降级为行级扫描
                if (matches.isEmpty()) {
                    matches = scanByLines(lines, config);
                }
            } else {
                matches = scanByLines(lines, config);
            }

            // 去重：同一行同一关键字只保留一条
            matches = deduplicateMatches(matches);

            context.incrementScannedFile();
            return new FileScanResult(filePath, "java", matches, fileSize);

        } catch (IOException e) {
            log.error("读取 Java 文件失败: {}", filePath, e);
            context.incrementErrorFile();
            return new FileScanResult(filePath, "java", List.of(), fileSize,
                    true, e.getMessage());
        } catch (Exception e) {
            log.error("扫描 Java 文件异常: {}", filePath, e);
            context.incrementErrorFile();
            return new FileScanResult(filePath, "java", List.of(), fileSize,
                    true, e.getMessage());
        }
    }

    /**
     * 基于 JavaParser AST 的精确扫描。
     */
    private List<CodeMatch> scanWithAst(Path filePath, List<String> lines) {
        List<CodeMatch> matches = new ArrayList<>();
        ScannerConfig config = context.getConfig();

        ParseResult<CompilationUnit> parseResult;
        try {
            parseResult = javaParser.parse(filePath);
        } catch (IOException e) {
            log.debug("AST 解析 IO 异常，将降级为行级扫描: {} - {}", filePath, e.getMessage());
            return matches;
        }
        if (parseResult.getResult().isEmpty()) {
            log.debug("AST 解析失败，将降级为行级扫描: {}", filePath);
            return matches;
        }

        CompilationUnit cu = parseResult.getResult().get();

        // 1. 扫描 import 语句
        for (ImportDeclaration importDecl : cu.getImports()) {
            String importLine = "import " + importDecl.getNameAsString() + ";";
            int lineNum = importDecl.getBegin().map(pos -> pos.line).orElse(0);
            for (String cryptoPattern : config.getCryptoImportPatterns()) {
                if (importDecl.getNameAsString().toLowerCase().contains(cryptoPattern.toLowerCase())) {
                    matches.add(new CodeMatch(lineNum, importLine, cryptoPattern, MatchCategory.IMPORT));
                    break;
                }
            }
            // import 行也做通用关键字匹配
            if (KeywordMatcher.containsPasswordKeyword(importLine, config)) {
                matches.addAll(KeywordMatcher.matchLine(
                        getLineContent(lines, lineNum), lineNum, config, MatchCategory.IMPORT));
            }
        }

        // 2. 访问 AST 节点：类、方法、字段、注解、方法调用、字符串
        cu.accept(new PasswordAstVisitor(lines, config, matches), null);

        // 3. 行级补充：捕获 AST 可能遗漏的模式（如注释中的示例密码）
        for (int i = 0; i < lines.size(); i++) {
            String line = lines.get(i);
            int lineNum = i + 1;
            if (HARDCODED_SECRET_PATTERN.matcher(line).find()) {
                matches.add(new CodeMatch(lineNum, line, "hardcoded-secret",
                        MatchCategory.STRING_LITERAL, "疑似硬编码凭证"));
            }
        }

        return matches;
    }

    /**
     * 基于关键字正则的行级扫描（降级方案）。
     */
    private List<CodeMatch> scanByLines(List<String> lines, ScannerConfig config) {
        List<CodeMatch> matches = new ArrayList<>();

        for (int i = 0; i < lines.size(); i++) {
            String line = lines.get(i);
            int lineNum = i + 1;
            String trimmed = line.trim();

            // 跳过空行和纯注释行（保留含关键字的文档注释）
            if (trimmed.isEmpty()) {
                continue;
            }

            MatchCategory category = inferCategoryFromLine(trimmed);
            matches.addAll(KeywordMatcher.matchLine(line, lineNum, config, category));

            // import 专项匹配
            if (trimmed.startsWith("import ")) {
                matches.addAll(KeywordMatcher.matchImports(List.of(line), config));
            }

            // 硬编码密码检测
            if (HARDCODED_SECRET_PATTERN.matcher(line).find()) {
                matches.add(new CodeMatch(lineNum, line, "hardcoded-secret",
                        MatchCategory.STRING_LITERAL, "疑似硬编码凭证"));
            }
        }

        return matches;
    }

    /**
     * 根据行内容推断匹配类别。
     */
    private MatchCategory inferCategoryFromLine(String trimmed) {
        if (trimmed.startsWith("import ")) {
            return MatchCategory.IMPORT;
        }
        if (trimmed.startsWith("@")) {
            return MatchCategory.ANNOTATION;
        }
        if (trimmed.contains("class ") || trimmed.contains("interface ")
                || trimmed.contains("enum ")) {
            return MatchCategory.CLASS_OR_INTERFACE;
        }
        if (trimmed.matches(".*\\b(public|private|protected|static)\\b.*\\(.*\\).*")) {
            return MatchCategory.METHOD;
        }
        return MatchCategory.KEYWORD;
    }

    private static String getLineContent(List<String> lines, int lineNum) {
        if (lineNum <= 0 || lineNum > lines.size()) {
            return "";
        }
        return lines.get(lineNum - 1);
    }

    /**
     * 对匹配结果去重。
     */
    private List<CodeMatch> deduplicateMatches(List<CodeMatch> matches) {
        Set<CodeMatch> unique = new LinkedHashSet<>(matches);
        return new ArrayList<>(unique);
    }

    /**
     * AST 访问器：遍历语法树中的密码相关节点。
     */
    private static class PasswordAstVisitor extends VoidVisitorAdapter<Void> {

        private final List<String> lines;
        private final ScannerConfig config;
        private final List<CodeMatch> matches;

        PasswordAstVisitor(List<String> lines, ScannerConfig config, List<CodeMatch> matches) {
            this.lines = lines;
            this.config = config;
            this.matches = matches;
        }

        @Override
        public void visit(ClassOrInterfaceDeclaration decl, Void arg) {
            String name = decl.getNameAsString();
            if (KeywordMatcher.matchesPasswordKeywordInName(name, config)) {
                int lineNum = decl.getBegin().map(p -> p.line).orElse(0);
                matches.add(new CodeMatch(lineNum, getLineContent(lines, lineNum),
                        name, MatchCategory.CLASS_OR_INTERFACE, name));
            }
            // 检查类上的注解
            for (AnnotationExpr annotation : decl.getAnnotations()) {
                checkAnnotation(annotation);
            }
            super.visit(decl, arg);
        }

        @Override
        public void visit(MethodDeclaration decl, Void arg) {
            String name = decl.getNameAsString();
            if (KeywordMatcher.matchesPasswordKeywordInName(name, config)) {
                int lineNum = decl.getBegin().map(p -> p.line).orElse(0);
                String context = buildMethodContext(decl);
                matches.add(new CodeMatch(lineNum, getLineContent(lines, lineNum),
                        name, MatchCategory.METHOD, context));
            }
            for (AnnotationExpr annotation : decl.getAnnotations()) {
                checkAnnotation(annotation);
            }
            super.visit(decl, arg);
        }

        @Override
        public void visit(FieldDeclaration decl, Void arg) {
            for (VariableDeclarator variable : decl.getVariables()) {
                String name = variable.getNameAsString();
                if (KeywordMatcher.matchesPasswordKeywordInName(name, config)) {
                    int lineNum = variable.getBegin().map(p -> p.line).orElse(0);
                    matches.add(new CodeMatch(lineNum, getLineContent(lines, lineNum),
                            name, MatchCategory.VARIABLE_OR_FIELD, name));
                }
            }
            for (AnnotationExpr annotation : decl.getAnnotations()) {
                checkAnnotation(annotation);
            }
            super.visit(decl, arg);
        }

        @Override
        public void visit(MethodCallExpr expr, Void arg) {
            String methodName = expr.getNameAsString();
            if (KeywordMatcher.matchesPasswordKeywordInName(methodName, config)) {
                int lineNum = expr.getBegin().map(p -> p.line).orElse(0);
                matches.add(new CodeMatch(lineNum, getLineContent(lines, lineNum),
                        methodName, MatchCategory.METHOD_CALL, expr.toString()));
            }
            super.visit(expr, arg);
        }

        @Override
        public void visit(StringLiteralExpr expr, Void arg) {
            String value = expr.getValue();
            // 字符串本身含 password 等关键字，或所在行符合硬编码模式
            int lineNum = expr.getBegin().map(p -> p.line).orElse(0);
            String line = getLineContent(lines, lineNum);
            if (KeywordMatcher.containsPasswordKeyword(value, config)
                    || HARDCODED_SECRET_PATTERN.matcher(line).find()) {
                matches.add(new CodeMatch(lineNum, line, value,
                        MatchCategory.STRING_LITERAL, "字符串字面量"));
            }
            super.visit(expr, arg);
        }

        private void checkAnnotation(AnnotationExpr annotation) {
            String annName = annotation.getNameAsString();
            for (String keyword : config.getPasswordAnnotationKeywords()) {
                if (annName.toLowerCase().contains(keyword.toLowerCase())) {
                    int lineNum = annotation.getBegin().map(p -> p.line).orElse(0);
                    matches.add(new CodeMatch(lineNum, getLineContent(lines, lineNum),
                            annName, MatchCategory.ANNOTATION, annName));
                    break;
                }
            }
        }

        private String buildMethodContext(MethodDeclaration decl) {
            return decl.getType().asString() + " " + decl.getNameAsString() + "(...)";
        }
    }
}
