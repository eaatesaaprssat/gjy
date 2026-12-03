package com.service;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 一次商用密码 CrySL/SAST 扫描的结构化结果。
 */
public class CommercialCryptoSastResult {
    public enum Status {
        SUCCESS, SKIPPED, FAILED
    }

    private final Status status;
    private final String message;
    private final List<Finding> findings;
    private final List<Path> analyzedArtifacts;
    private final List<Path> reportDirectories;
    private final Map<String, Double> timings = new LinkedHashMap<>();
    private int sourceFilesDiscovered;
    private int sourceFilesMatched;
    private boolean analysisCopyAdapted;
    private boolean executionComplete = true;
    public void setExecutionComplete(boolean value) { executionComplete = value; }
    public boolean isAnalysisCopyAdapted() { return analysisCopyAdapted; }
    public void setAnalysisCopyAdapted(boolean value) { analysisCopyAdapted = value; }

    public CommercialCryptoSastResult(Status status, String message,
                                      List<Finding> findings,
                                      List<Path> analyzedArtifacts,
                                      List<Path> reportDirectories) {
        this.status = status;
        this.message = message;
        this.findings = Collections.unmodifiableList(new ArrayList<>(findings));
        this.analyzedArtifacts = Collections.unmodifiableList(new ArrayList<>(analyzedArtifacts));
        this.reportDirectories = Collections.unmodifiableList(new ArrayList<>(reportDirectories));
    }

    public static CommercialCryptoSastResult skipped(String message) {
        return new CommercialCryptoSastResult(Status.SKIPPED, message, List.of(), List.of(), List.of());
    }

    /** Import filtering proved that no CrySL SPEC applies, so no scan is required. */
    public static CommercialCryptoSastResult notApplicable(String message) {
        return new CommercialCryptoSastResult(Status.SUCCESS, message, List.of(), List.of(), List.of());
    }

    public static CommercialCryptoSastResult failed(String message, List<Path> reportDirectories) {
        return new CommercialCryptoSastResult(Status.FAILED, message, List.of(), List.of(), reportDirectories);
    }

    public Status getStatus() {
        return status;
    }

    public String getMessage() {
        return message;
    }

    public List<Finding> getFindings() {
        return findings;
    }

    public List<Path> getAnalyzedArtifacts() {
        return analyzedArtifacts;
    }

    public List<Path> getReportDirectories() {
        return reportDirectories;
    }

    public Map<String, Double> getTimings() {
        return timings;
    }

    public int getSourceFilesDiscovered() {
        return sourceFilesDiscovered;
    }

    public void setSourceFilesDiscovered(int sourceFilesDiscovered) {
        this.sourceFilesDiscovered = sourceFilesDiscovered;
    }

    public int getSourceFilesMatched() {
        return sourceFilesMatched;
    }

    public void setSourceFilesMatched(int sourceFilesMatched) {
        this.sourceFilesMatched = sourceFilesMatched;
    }

    public boolean isComplete() {
        return status == Status.SUCCESS && executionComplete;
    }

    public static class Finding {
        private final String errorType;
        private final String violatedRule;
        private final String className;
        private String sourceFile;
        private final String method;
        private final String statement;
        private final int lineNumber;
        private final String message;
        private final String ruleSet;
        private final boolean commercialRule;

        public Finding(String errorType, String violatedRule, String className,
                       String method, String statement, int lineNumber, String message,
                       String ruleSet, boolean commercialRule) {
            this.errorType = errorType;
            this.violatedRule = violatedRule;
            this.className = className;
            this.method = method;
            this.statement = statement;
            this.lineNumber = lineNumber;
            this.message = message;
            this.ruleSet = ruleSet;
            this.commercialRule = commercialRule;
        }

        public String getErrorType() {
            return errorType;
        }

        public String getViolatedRule() {
            return violatedRule;
        }

        public String getClassName() {
            return className;
        }

        public String getSourceFile() {
            return sourceFile;
        }

        public void setSourceFile(String sourceFile) {
            this.sourceFile = sourceFile;
        }

        public String getSourceLocation() {
            String file = sourceFile == null || sourceFile.isBlank() ? "源文件未知" : sourceFile;
            return lineNumber > 0 ? file + ":" + lineNumber : file;
        }

        public String getMethod() {
            return method;
        }

        public String getStatement() {
            return statement;
        }

        public int getLineNumber() {
            return lineNumber;
        }

        public String getMessage() {
            return message;
        }

        public String getRuleSet() {
            return ruleSet;
        }

        public boolean isCommercialRule() {
            return commercialRule;
        }

        /**
         * 根据规则类及其方法上下文归属国密算法。部分参数类是多个算法共用的，
         * 无法可靠归属时返回“通用国密参数”，不做猜测。
         */
        public String getAlgorithm() {
            if ("org.bouncycastle.crypto.digests.MD5Digest".equals(violatedRule)) return "MD5";
            if ("java.security.MessageDigest".equals(violatedRule)) {
                var value = java.util.regex.Pattern.compile("with value \"([^\"]+)\"").matcher(safe(message));
                if (value.find()) return value.group(1);
            }
            String context = String.join(" ", safe(violatedRule), safe(className),
                    safe(method), safe(statement), safe(message)).toLowerCase();
            if (context.contains("sm2")) {
                return "SM2";
            }
            if (context.contains("sm3")) {
                return "SM3";
            }
            if (context.contains("sm4")) {
                return "SM4";
            }
            if (context.contains("zuc")) {
                return "ZUC";
            }
            if (context.contains("parameterswithid") || context.contains("parameterswithrandom")) {
                return "SM2";
            }
            return "通用国密参数";
        }

        public String getStandardCategory() {
            if ("java.security.MessageDigest".equals(violatedRule)
                    || safe(violatedRule).endsWith("Digest")) return "摘要算法";
            String context = String.join(" ", safe(violatedRule), safe(className),
                    safe(method), safe(statement), safe(message)).toLowerCase();
            if (context.contains("aes") || context.contains("rijndael") || context.contains("cipher")) {
                return "对称加密";
            }
            if (context.contains("rsa")) {
                return "RSA";
            }
            if (context.contains("ec") || context.contains("ecdsa") || context.contains("keyagreement")) {
                return "椭圆曲线/密钥协商";
            }
            if (context.contains("digest") || context.contains("sha") || context.contains("hash")) {
                return "摘要算法";
            }
            if (context.contains("mac")) {
                return "消息认证码";
            }
            if (context.contains("ssl") || context.contains("tls") || context.contains("trustmanager")) {
                return "TLS/证书";
            }
            if (context.contains("jwt") || context.contains("token")) {
                return "JWT身份鉴别";
            }
            if (context.contains("ldap") || context.contains("http") || context.contains("ftp")
                    || context.contains("telnet") || context.contains("protocol")) {
                return "安全传输协议";
            }
            if (context.contains("random")) {
                return "安全随机数";
            }
            if (context.contains("key")) {
                return "密钥管理";
            }
            return "通用密码 API";
        }

        private static String safe(String value) {
            return value == null ? "" : value;
        }
    }
}
