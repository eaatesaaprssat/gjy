package com.cryptoanalyzer.analyzer;

import com.cryptoanalyzer.analyzer.model.ImportAnalysis;
import com.cryptoanalyzer.analyzer.support.CodeMeta;
import com.cryptoanalyzer.model.FileScanResult;
import com.cryptoanalyzer.model.MatchCategory;
import com.cryptoanalyzer.model.ProjectScanResult;
import com.cryptoanalyzer.util.SourceFileType;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Import / Include 分析器。
 * <p>识别 Java import 与 C++ #include 中的加密相关依赖。</p>
 */
public class ImportAnalyzer {

    private static final Map<String, String> CRYPTO_PACKAGES = new LinkedHashMap<>();

    static {
        CRYPTO_PACKAGES.put("javax.crypto", "JCA 加密扩展");
        CRYPTO_PACKAGES.put("java.security", "JCA 安全框架");
        CRYPTO_PACKAGES.put("java.security.interfaces", "JCA 安全接口");
        CRYPTO_PACKAGES.put("java.security.spec", "JCA 密钥规范");
        CRYPTO_PACKAGES.put("org.springframework.security.crypto", "Spring Security Crypto");
        CRYPTO_PACKAGES.put("org.springframework.security.core", "Spring Security Core");
        CRYPTO_PACKAGES.put("org.springframework.security.config", "Spring Security Config");
        CRYPTO_PACKAGES.put("org.springframework.security.web", "Spring Security Web");
        CRYPTO_PACKAGES.put("org.apache.shiro.crypto", "Apache Shiro Crypto");
        CRYPTO_PACKAGES.put("org.apache.shiro.authc", "Apache Shiro 认证");
        CRYPTO_PACKAGES.put("cn.hutool.crypto", "Hutool 加密工具");
        CRYPTO_PACKAGES.put("org.jasypt", "Jasypt 配置加密");
        CRYPTO_PACKAGES.put("io.jsonwebtoken", "JJWT");
        CRYPTO_PACKAGES.put("com.auth0.jwt", "Auth0 JWT");
        CRYPTO_PACKAGES.put("org.bouncycastle", "Bouncy Castle");
        CRYPTO_PACKAGES.put("cn.hutool.jwt", "Hutool JWT");
        CRYPTO_PACKAGES.put("org.springframework.security.oauth2", "Spring OAuth2");
        CRYPTO_PACKAGES.put("openssl/", "OpenSSL");
        CRYPTO_PACKAGES.put("crypto++", "Crypto++");
        CRYPTO_PACKAGES.put("cryptopp", "Crypto++");
        CRYPTO_PACKAGES.put("sodium.h", "libsodium");
        CRYPTO_PACKAGES.put("libsodium", "libsodium");
        CRYPTO_PACKAGES.put("mbedtls/", "mbed TLS");
        CRYPTO_PACKAGES.put("gcrypt.h", "Libgcrypt");
        CRYPTO_PACKAGES.put("botan/", "Botan");
        CRYPTO_PACKAGES.put("jwt-cpp", "jwt-cpp");
        CRYPTO_PACKAGES.put("jwt.h", "libjwt");
        CRYPTO_PACKAGES.put("libjwt", "libjwt");
        CRYPTO_PACKAGES.put("bcrypt.h", "libbcrypt");
        CRYPTO_PACKAGES.put("argon2.h", "libargon2");
        CRYPTO_PACKAGES.put("hashlib", "Python hashlib");
        CRYPTO_PACKAGES.put("hmac", "Python hmac");
        CRYPTO_PACKAGES.put("secrets", "Python secrets");
        CRYPTO_PACKAGES.put("cryptography", "Python cryptography");
        CRYPTO_PACKAGES.put("Crypto.Cipher", "PyCryptodome");
        CRYPTO_PACKAGES.put("Crypto.Hash", "PyCryptodome");
        CRYPTO_PACKAGES.put("jwt", "PyJWT");
        CRYPTO_PACKAGES.put("PyJWT", "PyJWT");
        CRYPTO_PACKAGES.put("jose", "python-jose");
        CRYPTO_PACKAGES.put("bcrypt", "bcrypt (Python)");
        CRYPTO_PACKAGES.put("passlib", "Passlib");
        CRYPTO_PACKAGES.put("nacl", "PyNaCl");
        CRYPTO_PACKAGES.put("werkzeug.security", "Werkzeug Security");
        CRYPTO_PACKAGES.put("django.contrib.auth", "Django Auth");
        CRYPTO_PACKAGES.put("flask_jwt", "Flask-JWT");
        CRYPTO_PACKAGES.put("itsdangerous", "ItsDangerous");
    }

    public List<ImportAnalysis> analyze(ProjectScanResult scanResult,
                                        Map<Path, List<CodeMeta.ClassMeta>> projectMeta) {
        Set<ImportAnalysis> results = new LinkedHashSet<>();

        for (FileScanResult fileResult : scanResult.getMatchedFileResults()) {
            if (!SourceFileType.isSourceCode(fileResult.getFileExtension())) {
                continue;
            }
            fileResult.getMatches().stream()
                    .filter(m -> m.getCategory() == MatchCategory.IMPORT)
                    .forEach(match -> addFromImportLine(results, fileResult.getFilePath(),
                            match.getLineNumber(), match.getMatchedLine().trim(),
                            fileResult.getFileExtension()));
        }

        for (Map.Entry<Path, List<CodeMeta.ClassMeta>> entry : projectMeta.entrySet()) {
            for (CodeMeta.ClassMeta meta : entry.getValue()) {
                for (String importPath : meta.getImports()) {
                    addFromImportPath(results, meta.getFilePath(), 0, importPath, meta.getLanguage());
                }
            }
        }

        return new ArrayList<>(results);
    }

    private void addFromImportLine(Set<ImportAnalysis> results, Path filePath,
                                   int lineNumber, String importLine, String extension) {
        if (SourceFileType.isCpp(extension)) {
            String includePath = extractIncludePath(importLine);
            if (includePath != null) {
                categorizeImport(results, filePath, lineNumber, importLine, includePath, "cpp");
            }
            return;
        }
        if (SourceFileType.isPython(extension)) {
            String pythonImport = extractPythonImportPath(importLine);
            if (pythonImport != null) {
                categorizeImport(results, filePath, lineNumber, importLine, pythonImport, "python");
            }
            return;
        }
        String importPath = extractImportPath(importLine);
        if (importPath != null) {
            categorizeImport(results, filePath, lineNumber, importLine, importPath, "java");
        }
    }

    private void addFromImportPath(Set<ImportAnalysis> results, Path filePath,
                                   int lineNumber, String importPath, String language) {
        String importLine = switch (language.toLowerCase()) {
            case "java" -> "import " + importPath + ";";
            case "cpp" -> "#include <" + importPath + ">";
            case "python" -> "import " + importPath;
            default -> importPath;
        };
        categorizeImport(results, filePath, lineNumber, importLine, importPath, language);
    }

    private void categorizeImport(Set<ImportAnalysis> results, Path filePath,
                                  int lineNumber, String importLine, String importPath,
                                  String language) {
        for (Map.Entry<String, String> entry : CRYPTO_PACKAGES.entrySet()) {
            if (importPath.startsWith(entry.getKey()) || importPath.contains(entry.getKey())) {
                String framework = entry.getValue();
                if ("cpp".equalsIgnoreCase(language)) {
                    framework = framework + " (C++)";
                } else if ("python".equalsIgnoreCase(language)) {
                    framework = framework + " (Python)";
                }
                results.add(new ImportAnalysis(
                        filePath, lineNumber, importLine, entry.getKey(), framework));
                break;
            }
        }
    }

    private String extractImportPath(String importLine) {
        if (!importLine.contains("import ")) {
            return null;
        }
        String path = importLine.replace("import ", "").replace(";", "").trim();
        if (path.startsWith("static ")) {
            path = path.substring(7).trim();
        }
        return path;
    }

    private String extractIncludePath(String includeLine) {
        int start = includeLine.indexOf('<');
        int end = includeLine.indexOf('>');
        if (start >= 0 && end > start) {
            return includeLine.substring(start + 1, end);
        }
        start = includeLine.indexOf('"');
        end = includeLine.lastIndexOf('"');
        if (start >= 0 && end > start) {
            return includeLine.substring(start + 1, end);
        }
        return null;
    }

    private String extractPythonImportPath(String importLine) {
        String trimmed = importLine.trim();
        if (trimmed.startsWith("from ")) {
            int importIdx = trimmed.indexOf(" import ");
            if (importIdx > 5) {
                return trimmed.substring(5, importIdx).trim();
            }
        }
        if (trimmed.startsWith("import ")) {
            String modules = trimmed.substring(7).trim();
            int asIdx = modules.indexOf(" as ");
            if (asIdx > 0) {
                modules = modules.substring(0, asIdx).trim();
            }
            int commaIdx = modules.indexOf(',');
            return commaIdx > 0 ? modules.substring(0, commaIdx).trim() : modules;
        }
        return null;
    }
}
