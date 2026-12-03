package com.cryptoanalyzer.util;

import com.cryptoanalyzer.config.ScannerConfig;
import com.cryptoanalyzer.model.CodeMatch;
import com.cryptoanalyzer.model.MatchCategory;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 密码、加密关键字匹配工具类
 * <p>
 * 工具类全部为静态方法，无需实例化；统一提供正则、字符串包含匹配能力
 * 两处调用场景：
 * 1. JavaFileScanner：扫描Java源码行、import导入语句
 * 2. DirectoryScanner内部配置文件扫描：扫描yml/xml/properties配置键名
 * 内置四种匹配逻辑：单行关键字匹配、关键字存在判断、加密包导入匹配、配置文件key匹配。
 * 算法识别（DES/AES/MD5 等）不在此做字母子串匹配，由各语言 import + API 调用签名完成。
 * </p>
 */
public final class KeywordMatcher {

    /**
     * 私有无参构造方法
     * 工具类不允许外部new实例，私有化构造杜绝实例化
     */
    private KeywordMatcher() {
    }

    /**
     * 对单行完整文本执行正则匹配，提取所有命中的密码/加密关键字
     *
     * @param line     当前待扫描的一行原始文本
     * @param lineNum  当前文本所在文件行号（从1开始）
     * @param config   全局扫描配置对象，内置预编译好的关键字正则
     * @param category 匹配结果分类（Java代码/配置文件/导入包等）
     * @return 该行所有命中关键字的CodeMatch结果集合，无匹配则返回空列表
     */
    public static List<CodeMatch> matchLine(String line, int lineNum,
                                            ScannerConfig config, MatchCategory category) {
        // 初始化存储当前行匹配结果的集合
        List<CodeMatch> results = new ArrayList<>();
        // 从配置中获取全局预编译的关键字正则（懒加载、线程安全）
        Pattern pattern = config.getKeywordPattern();
        // 根据当前行文本生成正则匹配器
        Matcher matcher = pattern.matcher(line);

        // 循环查找该行内所有匹配到的关键字，一处匹配生成一条记录
        while (matcher.find()) {
            results.add(new CodeMatch(
                    lineNum,
                    matcher.start() + 1, // 匹配内容起始字符位置，前端展示从1计数
                    line,                // 完整原始行文本
                    matcher.group(1),    // 捕获到的关键字原文
                    category,            // 匹配类型标记
                    ""                   // 预留扩展字段，默认为空
            ));
        }
        return results;
    }

    /**
     * 快速判断：当前文本是否包含任意密码、加密相关关键字
     * 仅做存在性校验，不收集详细匹配结果，用于前置过滤提升性能
     *
     * @param text   待检测的一行完整文本
     * @param config 扫描配置，提供关键字正则
     * @return true：存在关键字；false：无任何敏感关键字
     */
    public static boolean containsPasswordKeyword(String text, ScannerConfig config) {
        // 正则find()只要找到一处匹配直接返回true，提前终止
        return config.getKeywordPattern().matcher(text).find();
    }

    /**
     * 判断标识符（类名、方法名、字段名等）是否包含密码相关关键字。
     * <p>
     * 支持 camelCase / snake_case 复合命名（如 {@code encryptPassword}、{@code verify_password}），
     * 不用于普通文本行，避免 {@code description} 误匹配 {@code des}、{@code HashMap} 误匹配 {@code hash}。
     * </p>
     */
    public static boolean containsPasswordKeywordInIdentifier(String identifier, ScannerConfig config) {
        if (identifier == null || identifier.isBlank()) {
            return false;
        }
        for (String keyword : config.getPasswordKeywords()) {
            if (containsKeywordInIdentifier(identifier, keyword)) {
                return true;
            }
        }
        return false;
    }

    /**
     * 名称匹配：整词匹配（{@link #containsPasswordKeyword}）或标识符内复合词匹配。
     */
    public static boolean matchesPasswordKeywordInName(String name, ScannerConfig config) {
        return containsPasswordKeyword(name, config)
                || containsPasswordKeywordInIdentifier(name, config);
    }

    private static boolean containsKeywordInIdentifier(String identifier, String keyword) {
        if (keyword == null || keyword.isEmpty()) {
            return false;
        }
        if (identifier.equalsIgnoreCase(keyword)) {
            return true;
        }
        String pattern = "(?i)(?:^|[a-z0-9_])" + Pattern.quote(keyword) + "(?:$|_|(?=[A-Z][a-z]))";
        return Pattern.compile(pattern).matcher(identifier).find();
    }

    /**
     * 批量扫描Java所有import导入语句，匹配加密、安全相关依赖包路径
     * 用于识别代码中引入的加密工具类（JDK加密、SpringSecurity、Hutool、BC等）
     *
     * @param importLines Java文件全部import行文本集合
     * @param config      扫描配置，内置加密包匹配规则列表
     * @return 命中加密导入包的匹配结果集合
     */
    public static List<CodeMatch> matchImports(List<String> importLines,
                                               ScannerConfig config) {
        List<CodeMatch> results = new ArrayList<>();
        // 遍历每一行import语句，i为集合下标（从0开始）
        for (int i = 0; i < importLines.size(); i++) {
            String line = importLines.get(i);
            // 去除首尾空格后，非import开头直接跳过本行
            if (!line.trim().startsWith("import ")) {
                continue;
            }
            // 遍历所有预设加密包匹配规则
            for (String cryptoPattern : config.getCryptoImportPatterns()) {
                // 全部转小写，忽略大小写匹配包路径
                if (line.toLowerCase().contains(cryptoPattern.toLowerCase())) {
                    // 生成导入包匹配记录，行号=下标+1
                    results.add(new CodeMatch(
                            i + 1,
                            line,
                            cryptoPattern,
                            MatchCategory.IMPORT
                    ));
                    // 一行只记录一次匹配，匹配成功跳出当前循环，避免重复记录
                    break;
                }
            }
        }
        return results;
    }

    /**
     * 批量扫描 C/C++ 的 #include 语句，匹配加密相关头文件。
     */
    public static List<CodeMatch> matchIncludes(List<String> includeLines,
                                                ScannerConfig config) {
        List<CodeMatch> results = new ArrayList<>();
        for (int i = 0; i < includeLines.size(); i++) {
            String line = includeLines.get(i);
            String trimmed = line.trim();
            if (!trimmed.startsWith("#include")) {
                continue;
            }
            for (String cryptoPattern : config.getCryptoImportPatterns()) {
                if (line.toLowerCase().contains(cryptoPattern.toLowerCase())) {
                    results.add(new CodeMatch(
                            i + 1,
                            line,
                            cryptoPattern,
                            MatchCategory.IMPORT
                    ));
                    break;
                }
            }
        }
        return results;
    }

    /**
     * 批量扫描 Python 的 import / from import 语句，匹配加密相关模块。
     */
    public static List<CodeMatch> matchPythonImports(List<String> importLines,
                                                     ScannerConfig config) {
        List<CodeMatch> results = new ArrayList<>();
        for (int i = 0; i < importLines.size(); i++) {
            String line = importLines.get(i);
            String trimmed = line.trim();
            if (!trimmed.startsWith("import ") && !trimmed.startsWith("from ")) {
                continue;
            }
            for (String cryptoPattern : config.getCryptoImportPatterns()) {
                if (line.toLowerCase().contains(cryptoPattern.toLowerCase())) {
                    results.add(new CodeMatch(
                            i + 1,
                            line,
                            cryptoPattern,
                            MatchCategory.IMPORT
                    ));
                    break;
                }
            }
        }
        return results;
    }

    /**
     * 专门匹配配置文件（yml/yaml/properties/xml）中的敏感key
     * 匹配规则：包含password/secret/key等关键词，且后方紧跟 : 或 = 赋值符号
     * 自动过滤 # // <!-- 注释行，注释内的敏感词不纳入扫描结果
     *
     * @param line     配置文件单行文本
     * @param lineNum  当前行号
     * @param config   扫描配置，内置配置文件敏感key关键词列表
     * @return 该行命中的配置项匹配结果集合
     */
    public static List<CodeMatch> matchConfigKey(String line, int lineNum,
                                                 ScannerConfig config) {
        List<CodeMatch> results = new ArrayList<>();
        String trimmed = line.trim();

        // 过滤各类配置文件注释行，注释内容不扫描
        if (trimmed.startsWith("#") || trimmed.startsWith("//") || trimmed.startsWith("<!--")) {
            return results;
        }

        // 遍历所有配置文件敏感关键词模板
        for (String keyPattern : config.getConfigKeyPatterns()) {
            // 构建正则：匹配前后带字符、中间含敏感词、后面紧跟冒号/等号的配置key
            // (?i) 忽略大小写；Pattern.quote转义关键词特殊字符；[\\w.-]匹配配置key允许的字符
            Pattern p = Pattern.compile("(?i)[\\w.-]*" + Pattern.quote(keyPattern) + "[\\w.-]*\\s*[:=]");
            Matcher m = p.matcher(line);
            // 当前关键词匹配成功
            if (m.find()) {
                results.add(new CodeMatch(
                        lineNum,
                        m.start() + 1, // 匹配字符起始位置
                        line,
                        keyPattern,
                        MatchCategory.CONFIG_ENTRY
                ));
                // 一行只记录一条匹配，跳出循环防止重复
                break;
            }
        }
        return results;
    }
}