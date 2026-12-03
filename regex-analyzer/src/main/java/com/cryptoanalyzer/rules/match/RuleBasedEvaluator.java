package com.cryptoanalyzer.rules.match;

import com.cryptoanalyzer.analyzer.support.LanguageCryptoApiCatalog;
import com.cryptoanalyzer.analyzer.support.LanguageCryptoApiDetector;
import com.cryptoanalyzer.model.FileScanResult;
import com.cryptoanalyzer.model.ProjectScanResult;
import com.cryptoanalyzer.rules.RuleResult;
import com.cryptoanalyzer.util.FileUtils;
import com.cryptoanalyzer.util.SourceFileType;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 基于数据库匹配规则的测评引擎。
 * <p>
 * 重要规则（DENY、弱算法、硬编码密钥、弱随机）优先执行。
 * 静态无法确认的字段返回 {@link EvalVerdict#UNKNOWN}，测评可以不完整。
 * </p>
 */
public class RuleBasedEvaluator {

    private static final Logger log = LoggerFactory.getLogger(RuleBasedEvaluator.class);
    private static final Pattern LITERAL_ASSIGN = Pattern.compile(
            "(?:=|:)\\s*([\"'])[^\"']{4,}\\1|new\\s+byte\\s*\\[\\s*\\]\\s*\\{|=\\s*\\{");
    private static final Pattern FIXED_IV = Pattern.compile(
            "(?i)(IvParameterSpec|iv|nonce)\\s*=\\s*([\"']|new\\s+byte)");
    private final List<MatchRuleDef> rules;
    private final boolean importantFirst;

    public RuleBasedEvaluator(List<MatchRuleDef> rules) {
        this(rules, true);
    }

    public RuleBasedEvaluator(List<MatchRuleDef> rules, boolean importantFirst) {
        this.rules = rules == null ? List.of() : List.copyOf(rules);
        this.importantFirst = importantFirst;
    }

    public List<MatchEvalResult> evaluate(ProjectScanResult scanResult) {
        List<MatchRuleDef> ordered = rules.stream()
                .sorted(Comparator.comparingInt(MatchRuleDef::getPriority)
                        .thenComparing(MatchRuleDef::getRuleCode, Comparator.nullsLast(String::compareTo)))
                .toList();

        List<SourceFile> files = loadFiles(scanResult);
        List<MatchEvalResult> results = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        boolean hardcodedEmitted = false;
        boolean weakRandomEmitted = false;

        log.info("按规则测评，共 {} 条规则，重要优先={}，源码文件 {}",
                ordered.size(), importantFirst, files.size());

        for (MatchRuleDef rule : ordered) {
            if (importantFirst && !rule.isImportant()
                    && !"KM".equalsIgnoreCase(rule.getModuleCode())
                    && !"RV".equalsIgnoreCase(rule.getModuleCode())) {
                // 非重要 ALLOW 规则仅做 DENY/条件模式补充，跳过纯发现
                if (rule.isAllow()) {
                    continue;
                }
            }
            for (SourceFile file : files) {
                List<LineHit> algoHits = findAlgorithmHits(file, rule);
                if (rule.isDeny() && !algoHits.isEmpty()) {
                    for (LineHit hit : algoHits) {
                        add(results, seen, fail(rule, file, hit,
                                "识别到禁止算法/模式 " + rule.getMatchKey() + "，按 DENY 规则直接判定不符合",
                                "停止使用该算法，替换为国密或当前策略允许的算法",
                                RuleResult.Severity.CRITICAL));
                    }
                    continue;
                }

                if (isEcb(rule) && !algoHits.isEmpty()) {
                    for (LineHit hit : algoHits) {
                        add(results, seen, fail(rule, file, hit,
                                "检测到 ECB 工作模式，不具备语义安全性",
                                "改用 GCM/CCM 等 AEAD 模式，或 CBC+独立完整性保护",
                                RuleResult.Severity.HIGH));
                    }
                    continue;
                }

                if ("KM".equalsIgnoreCase(rule.getModuleCode()) && !hardcodedEmitted) {
                    List<LineHit> keyHits = findHardcodedKeys(file, rule.getCodeKeyRegex());
                    if (!keyHits.isEmpty()) {
                        hardcodedEmitted = true;
                        for (LineHit hit : keyHits) {
                            add(results, seen, fail(rule, file, hit,
                                    "疑似硬编码密钥/口令/凭据，不符合密钥存储要求",
                                    "密钥应来自 HSM/OS_CSPRNG/APPROVED_DRBG，并存储于 HSM/TEE/密钥库或经 KEK 加密",
                                    RuleResult.Severity.HIGH));
                        }
                    }
                }

                if ("RV".equalsIgnoreCase(rule.getModuleCode()) && !weakRandomEmitted) {
                    List<LineHit> randHits = findHits(file, rule.getWeakRandomRegex(), null);
                    if (!randHits.isEmpty()) {
                        weakRandomEmitted = true;
                        for (LineHit hit : randHits) {
                            add(results, seen, fail(rule, file, hit,
                                    "检测到弱随机源或时间种子，禁止用于密钥、IV 或签名随机数",
                                    "改用 SecureRandom / OS_CSPRNG / APPROVED_DRBG",
                                    RuleResult.Severity.HIGH));
                        }
                    }
                    if (!algoHits.isEmpty() && rule.getForbidFixed() != null && rule.getForbidFixed() == 1) {
                        List<LineHit> fixed = findHits(file, FIXED_IV.pattern(), null);
                        for (LineHit hit : fixed) {
                            add(results, seen, fail(rule, file, hit,
                                    "检测到固定 IV/Nonce，禁止固定值",
                                    "每次加密使用合格随机源生成唯一 IV/Nonce",
                                    RuleResult.Severity.HIGH));
                        }
                    }
                }

                if (rule.isConditional() && !algoHits.isEmpty()) {
                    for (LineHit hit : algoHits) {
                        add(results, seen, unknown(rule, file, hit,
                                "已发现 " + rule.getMatchKey() + "，但静态分析无法完整核验 IV、完整性保护或密钥来源",
                                "联查密钥管理与随机值规则，补充配置或运行时证据"));
                    }
                }
            }
        }

        long fails = results.stream().filter(r -> r.getVerdict() == EvalVerdict.FAIL).count();
        long unknowns = results.stream().filter(r -> r.getVerdict() == EvalVerdict.UNKNOWN).count();
        log.info("规则测评完成：FAIL={} UNKNOWN={} 合计={}", fails, unknowns, results.size());
        return results;
    }

    private boolean isEcb(MatchRuleDef rule) {
        String mode = firstNonBlank(rule.getWorkMode(), rule.getWorkModeAllowed(), rule.getMatchKey());
        return mode != null && mode.toUpperCase(Locale.ROOT).contains("ECB");
    }

    private List<LineHit> findHardcodedKeys(SourceFile file, String regex) {
        if (isBlank(regex)) {
            return List.of();
        }
        List<LineHit> hits = new ArrayList<>();
        Pattern pattern = compileQuietly(regex);
        if (pattern == null) {
            return hits;
        }
        for (int i = 0; i < file.lines.size(); i++) {
            String line = file.lines.get(i);
            if (pattern.matcher(line).find() && LITERAL_ASSIGN.matcher(line).find()) {
                hits.add(new LineHit(i + 1, line.trim()));
            }
        }
        return hits;
    }

    private List<LineHit> findAlgorithmHits(SourceFile file, MatchRuleDef rule) {
        if (file.isSourceCode) {
            String family = LanguageCryptoApiCatalog.normalizeFamily(
                    firstNonBlank(rule.getAlgorithmFamily(), rule.getAlgorithmId(), rule.getMatchKey()));
            String mode = firstNonBlank(rule.getWorkMode(), rule.getWorkModeAllowed(), extractMode(rule.getMatchKey()));
            if ("ANY".equalsIgnoreCase(mode) || "NONE".equalsIgnoreCase(mode)) {
                mode = null;
            }
            List<LanguageCryptoApiDetector.LineHit> catalogHits =
                    LanguageCryptoApiDetector.findLineHits(file.language, file.imports, file.lines, family, mode);
            if (catalogHits != null) {
                return catalogHits.stream()
                        .map(hit -> new LineHit(hit.lineNumber(), hit.snippet()))
                        .toList();
            }
        }
        return findHits(file, rule.getCodeNameRegex(), rule.getApiNameRegex());
    }

    private static String extractMode(String matchKey) {
        if (matchKey == null || !matchKey.contains("-")) {
            return null;
        }
        String[] parts = matchKey.split("-");
        if (parts.length < 2) {
            return null;
        }
        String last = parts[parts.length - 1];
        if (last.matches("(?i)GCM|CCM|CBC|CTR|ECB|CFB|OFB|XTS|HMAC|OAEP|PSS")) {
            return last;
        }
        return null;
    }

    private List<LineHit> findHits(SourceFile file, String primary, String secondary) {
        List<LineHit> hits = new ArrayList<>();
        addRegexHits(hits, file, primary);
        addRegexHits(hits, file, secondary);
        return hits;
    }

    private void addRegexHits(List<LineHit> hits, SourceFile file, String regex) {
        if (isBlank(regex)) {
            return;
        }
        Pattern pattern = compileQuietly(regex);
        if (pattern == null) {
            return;
        }
        for (int i = 0; i < file.lines.size(); i++) {
            String line = file.lines.get(i);
            if (pattern.matcher(line).find()) {
                hits.add(new LineHit(i + 1, line.trim()));
            }
        }
    }

    private Pattern compileQuietly(String regex) {
        try {
            return Pattern.compile(regex);
        } catch (Exception e) {
            log.warn("规则正则编译失败: {} - {}", regex, e.getMessage());
            return null;
        }
    }

    private List<SourceFile> loadFiles(ProjectScanResult scanResult) {
        List<SourceFile> files = new ArrayList<>();
        if (scanResult == null) {
            return files;
        }
        for (FileScanResult fileResult : scanResult.getFileResults()) {
            String ext = fileResult.getFileExtension();
            if (!SourceFileType.isSourceCode(ext) && !isConfig(ext)) {
                continue;
            }
            try {
                List<String> lines = FileUtils.readAllLines(fileResult.getFilePath());
                String language = LanguageCryptoApiDetector.detectLanguage(fileResult.getFilePath());
                files.add(new SourceFile(fileResult.getFilePath(), lines, language,
                        SourceFileType.isSourceCode(ext)));
            } catch (IOException e) {
                log.warn("读取源码失败: {} - {}", fileResult.getFilePath(), e.getMessage());
            }
        }
        return files;
    }

    private boolean isConfig(String ext) {
        if (ext == null) {
            return false;
        }
        return Set.of("xml", "yml", "yaml", "properties", "json", "conf").contains(ext.toLowerCase(Locale.ROOT));
    }

    private void add(List<MatchEvalResult> results, Set<String> seen, MatchEvalResult result) {
        String key = result.getRuleCode() + "|" + result.getFilePath() + "|" + result.getLineNumber()
                + "|" + result.getVerdict() + "|" + result.getMessage();
        if (seen.add(key)) {
            results.add(result);
        }
    }

    private MatchEvalResult fail(MatchRuleDef rule, SourceFile file, LineHit hit,
                                 String message, String recommendation, RuleResult.Severity severity) {
        return new MatchEvalResult(
                rule.getRuleCode(), displayName(rule), rule.getModuleCode(), rule.getAllowStatus(),
                EvalVerdict.FAIL, severity, message, recommendation, rule.getStandardCodes(),
                file.path.toString(), hit.lineNumber, hit.snippet);
    }

    private MatchEvalResult unknown(MatchRuleDef rule, SourceFile file, LineHit hit,
                                    String message, String recommendation) {
        return new MatchEvalResult(
                rule.getRuleCode(), displayName(rule), rule.getModuleCode(), rule.getAllowStatus(),
                EvalVerdict.UNKNOWN, RuleResult.Severity.LOW, message, recommendation, rule.getStandardCodes(),
                file.path.toString(), hit.lineNumber, hit.snippet);
    }

    private String displayName(MatchRuleDef rule) {
        String key = rule.getMatchKey() == null ? rule.getRuleCode() : rule.getMatchKey();
        return rule.getRuleCode() + " " + key;
    }

    private static boolean isBlank(String text) {
        return text == null || text.isBlank();
    }

    private static String firstNonBlank(String... values) {
        for (String value : values) {
            if (!isBlank(value)) {
                return value;
            }
        }
        return null;
    }

    private static final class SourceFile {
        private final Path path;
        private final List<String> lines;

        private final String language;
        private final boolean isSourceCode;
        private final List<String> imports;

        private SourceFile(Path path, List<String> lines, String language, boolean isSourceCode) {
            this.path = path;
            this.lines = lines;

            this.language = language;
            this.isSourceCode = isSourceCode;
            this.imports = isSourceCode
                    ? LanguageCryptoApiDetector.extractImports(language, lines)
                    : List.of();
        }
    }

    private static final class LineHit {
        private final int lineNumber;
        private final String snippet;

        private LineHit(int lineNumber, String snippet) {
            this.lineNumber = lineNumber;
            this.snippet = snippet;
        }
    }
}
