package com.cryptoanalyzer.analyzer.support;

import java.nio.file.Path;
import java.util.List;

/**
 * 跨语言源码元信息模型，供 Java / C++ 分析器共用。
 */
public final class CodeMeta {

    public enum LayerType {
        CONTROLLER, SERVICE, REPOSITORY, CONFIG, CRYPTO_UTIL, OTHER
    }

    public static class ClassMeta {
        private final Path filePath;
        private final String namespace;
        private final String className;
        private final LayerType layerType;
        private final List<String> annotations;
        private final List<String> fieldTypes;
        private final List<String> imports;
        private final List<MethodMeta> methods;
        private final String language;

        public ClassMeta(Path filePath, String namespace, String className,
                         LayerType layerType, List<String> annotations,
                         List<String> fieldTypes, List<String> imports,
                         List<MethodMeta> methods, String language) {
            this.filePath = filePath;
            this.namespace = namespace;
            this.className = className;
            this.layerType = layerType;
            this.annotations = annotations;
            this.fieldTypes = fieldTypes;
            this.imports = imports;
            this.methods = methods;
            this.language = language;
        }

        public Path getFilePath() {
            return filePath;
        }

        public String getNamespace() {
            return namespace;
        }

        public String getPackageName() {
            return namespace;
        }

        public String getClassName() {
            return className;
        }

        public String getFullClassName() {
            return namespace.isEmpty() ? className : namespace + "." + className;
        }

        public LayerType getLayerType() {
            return layerType;
        }

        public List<String> getAnnotations() {
            return annotations;
        }

        public List<String> getFieldTypes() {
            return fieldTypes;
        }

        public List<String> getImports() {
            return imports;
        }

        public List<MethodMeta> getMethods() {
            return methods;
        }

        public String getLanguage() {
            return language;
        }

        public boolean isJava() {
            return "java".equalsIgnoreCase(language);
        }

        public boolean isCpp() {
            return "cpp".equalsIgnoreCase(language);
        }

        public boolean isPython() {
            return "python".equalsIgnoreCase(language);
        }
    }

    public static class MethodMeta {
        private final String methodName;
        private final int beginLine;
        private final List<String> methodCalls;
        private final List<String> annotations;
        private final String bodyText;

        public MethodMeta(String methodName, int beginLine, List<String> methodCalls,
                          List<String> annotations, String bodyText) {
            this.methodName = methodName;
            this.beginLine = beginLine;
            this.methodCalls = methodCalls;
            this.annotations = annotations;
            this.bodyText = bodyText;
        }

        public String getMethodName() {
            return methodName;
        }

        public int getBeginLine() {
            return beginLine;
        }

        public List<String> getMethodCalls() {
            return methodCalls;
        }

        public List<String> getAnnotations() {
            return annotations;
        }

        public String getBodyText() {
            return bodyText;
        }
    }

    private CodeMeta() {
    }
}
