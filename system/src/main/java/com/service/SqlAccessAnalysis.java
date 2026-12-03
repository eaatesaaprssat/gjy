package com.service;

import com.entity.RiskAlarm;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

/** Runs the shared, read-only SQL evidence extractor once per assessment. */
final class SqlAccessAnalysis {
    record Finding(String rule, String message, String file, int line) {
        RiskAlarm alarm(int systemId, int taskId) {
            RiskAlarm alarm = new RiskAlarm();
            alarm.setTaskId(taskId);
            alarm.setSystemId(systemId);
            alarm.setRiskType(5);
            alarm.setRiskLevel((rule.startsWith("AC-CODE") || rule.equals("AC-SQL-WILDCARD")) ? 2 : 1);
            alarm.setHandleStatus(0);
            alarm.setCreateTime(new Date());
            alarm.setRiskDesc((rule.startsWith("AC-CODE") ? "[后端权限分析][" : "[SQL权限分析][") + rule + "] " + message + " [" + file + ":" + line + "]");
            return alarm;
        }
    }

    record Result(int files, int backendFiles, List<String> evidence, Map<String,String> tables, List<Finding> findings, List<String> gaps) {
        private static String plainText(String text) {
            StringBuilder escaped = new StringBuilder();
            text.codePoints().forEach(c -> {
                if (Character.isLetterOrDigit(c) || c == ' ') escaped.appendCodePoint(c);
                else escaped.append("&#").append(c).append(";");
            });
            return escaped.toString();
        }

        String markdown() {
            StringBuilder report = new StringBuilder("\n## 数据库与后端权限检查\n");
            report.append("识别 ").append(files).append(" 个 SQL 文件和 ").append(backendFiles).append(" 个后端源码文件，发现 ").append(findings.size()).append(" 条风险。\n");
            tables.forEach((name,kind) -> report.append("- ").append(plainText(name)).append(" · ").append(kind).append("\n"));
            evidence.forEach(e -> report.append("- ").append(plainText(e)).append("\n"));
            findings.forEach(f -> report.append("- ").append(plainText(f.message())).append(" [").append(plainText(f.file())).append(":").append(f.line()).append("]\n"));
            gaps.forEach(g -> report.append("- 待核验：").append(plainText(g)).append("\n"));
            return report.toString();
        }
    }

    static Result analyze(Path project) throws Exception {
        Path classes = Path.of(SqlAccessAnalysis.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        Path script = classes.resolveSibling("security-flow").resolve("sql_access.py");
        Path output = Files.createTempFile("sql-access-", ".json");
        try {
            String python = JavaSecurityFlowAnalysisService.setting("crypto.python.executable","CRYPTO_PYTHON_EXECUTABLE","python");
            Process process = new ProcessBuilder(python, "-I", script.toString(), project.toString(), output.toString())
                    .redirectError(ProcessBuilder.Redirect.INHERIT).start();
            try {
                if (!process.waitFor(120, TimeUnit.SECONDS)) throw new IOException("SQL 权限分析超时");
                if (process.exitValue() != 0) throw new IOException("SQL 权限分析未完成");
                return new ObjectMapper().readValue(output.toFile(), Result.class);
            } finally {
                if (process.isAlive()) process.destroyForcibly();
            }
        } finally {
            Files.deleteIfExists(output);
        }
    }
}
