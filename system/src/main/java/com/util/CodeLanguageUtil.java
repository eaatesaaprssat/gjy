package com.util;

import com.cryptoanalyzer.util.SourceFileType;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Stream;

/**
 * 根据上传源码目录中的文件扩展名识别支持的检测语言。
 */
public final class CodeLanguageUtil {

    private static final Set<String> CONFIG_EXTENSIONS = Set.of("xml", "yml", "yaml", "properties");
    private static final Set<String> EXCLUDED_DIRECTORIES = Set.of(
            ".git", ".idea", ".vscode", "target", "build", "out", "dist",
            "node_modules", "__pycache__", ".venv", "venv", "site-packages", ".crypto-sast-reports");

    private CodeLanguageUtil() {
    }

    public static String detectLanguages(Path codeDir) {
        return detectProfile(codeDir).languageText();
    }

    /**
     * Detects source languages before engine execution. The profile is used as
     * the single routing decision, so Java and Python analyzers are not both
     * applied to a single-language project.
     */
    public static LanguageProfile detectProfile(Path codeDir) {
        return detectProfile(codeDir, 0);
    }

    public static LanguageProfile detectProfile(Path codeDir, Integer systemType) {
        Set<String> languages = new LinkedHashSet<>();
        if (codeDir == null || !Files.isDirectory(codeDir)) {
            return new LanguageProfile(0, 0, 0, 0, "");
        }
        int[] counts = new int[6];
        int type = systemType == null ? 1 : systemType;
        if (type < 0 || type > 2) return new LanguageProfile(0, 0, 0, 0, "");
        try (Stream<Path> walk = Files.walk(codeDir)) {
            walk.filter(path -> !isExcluded(codeDir, path))
                    .filter(Files::isRegularFile)
                    .forEach(path -> {
                        String ext = extensionOf(path);
                        if (type == 2) {
                            if (isCatalog(codeDir, path)) {
                                languages.add("配置"); counts[3]++;
                            }
                            return;
                        }
                        if (SourceFileType.isJava(ext)) {
                            languages.add("Java");
                            counts[0]++;
                        } else if (SourceFileType.isCpp(ext)) {
                            languages.add("C/C++");
                            counts[1]++;
                        } else if (SourceFileType.isPython(ext)) {
                            languages.add("Python");
                            counts[2]++;
                        } else if ("sql".equals(ext)) {
                            languages.add("SQL"); counts[4]++;
                        } else if (type == 0 && CONFIG_EXTENSIONS.contains(ext)) {
                            languages.add("配置");
                            counts[3]++;
                        }
                    });
        } catch (IOException e) {
            return new LanguageProfile(0, 0, 0, 0, "");
        }
        return new LanguageProfile(counts[0], counts[1], counts[2], counts[3],
                String.join(",", languages), counts[4], counts[5]);
    }

    public static boolean validCatalog(Path path) throws IOException {
        var entries = new com.fasterxml.jackson.databind.ObjectMapper().enable(com.fasterxml.jackson.databind.DeserializationFeature.FAIL_ON_TRAILING_TOKENS).readTree(path.toFile());
        if (entries == null || !entries.isArray()) return false;
        for (var item : entries) {
            if (!java.util.Set.of("data","file","database").contains(item.path("kind").asText())
                    || !item.path("name").isTextual() || item.path("name").asText().isBlank()) return false;
            var aliases = item.get("aliases");
            if (aliases != null) {
                if (!aliases.isArray()) return false;
                for (var alias : aliases) if (!alias.isTextual() || alias.asText().isBlank()) return false;
            }
        }
        return true;
    }

    public static boolean isCatalog(Path root, Path file) {
        if (!Files.isRegularFile(file) || isExcluded(root,file) || !"json".equals(extensionOf(file))) return false;
        try { return validCatalog(file); } catch (IOException ex) { return false; }
    }

    private static boolean isExcluded(Path root, Path path) {
        Path relative;
        try {
            relative = root.relativize(path);
        } catch (IllegalArgumentException e) {
            relative = path;
        }
        for (Path part : relative) {
            if (EXCLUDED_DIRECTORIES.contains(part.toString().toLowerCase())) {
                return true;
            }
        }
        return false;
    }

    private static String extensionOf(Path path) {
        String name = path.getFileName().toString();
        int dot = name.lastIndexOf('.');
        if (dot < 0 || dot == name.length() - 1) {
            return "";
        }
        return name.substring(dot + 1).toLowerCase();
    }

    public record LanguageProfile(int javaFiles, int cppFiles, int pythonFiles,
                                  int configFiles, String languageText, int databaseFiles, int ordinaryFiles) {
        public LanguageProfile(int javaFiles, int cppFiles, int pythonFiles, int configFiles, String languageText) {
            this(javaFiles, cppFiles, pythonFiles, configFiles, languageText, 0, 0);
        }
        public boolean hasJava() { return javaFiles > 0; }
        public boolean hasCpp() { return cppFiles > 0; }
        public boolean hasPython() { return pythonFiles > 0; }
        public boolean hasConfig() { return configFiles > 0; }
        public boolean hasSupportedSource() {
            return hasJava() || hasCpp() || hasPython() || hasConfig() || databaseFiles > 0 || ordinaryFiles > 0;
        }
        public int totalFiles() {
            return javaFiles + cppFiles + pythonFiles + configFiles + databaseFiles + ordinaryFiles;
        }
        public List<String> cryptoAnalyzerExtensions() {
            Set<String> extensions = new LinkedHashSet<>();
            if (hasJava()) extensions.add("java");
            if (hasCpp()) extensions.addAll(List.of("c", "cc", "cpp", "cxx", "h", "hpp", "hxx"));
            if (hasPython()) extensions.add("py");
            if (hasConfig()) { extensions.add("json"); }
            if (databaseFiles > 0) extensions.add("sql");
            return List.copyOf(extensions);
        }
    }
}
