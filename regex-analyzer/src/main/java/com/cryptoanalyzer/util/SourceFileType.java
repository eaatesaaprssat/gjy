package com.cryptoanalyzer.util;

import java.util.Set;

/**
 * 源码文件类型识别工具。
 */
public final class SourceFileType {

    private static final Set<String> JAVA_EXTENSIONS = Set.of("java");
    private static final Set<String> CPP_EXTENSIONS = Set.of("cpp", "cc", "cxx", "h", "hpp", "hxx", "c");
    private static final Set<String> PYTHON_EXTENSIONS = Set.of("py");

    private SourceFileType() {
    }

    public static boolean isJava(String extension) {
        return extension != null && JAVA_EXTENSIONS.contains(extension.toLowerCase());
    }

    public static boolean isCpp(String extension) {
        return extension != null && CPP_EXTENSIONS.contains(extension.toLowerCase());
    }

    public static boolean isPython(String extension) {
        return extension != null && PYTHON_EXTENSIONS.contains(extension.toLowerCase());
    }

    public static boolean isSourceCode(String extension) {
        return isJava(extension) || isCpp(extension) || isPython(extension);
    }
}
