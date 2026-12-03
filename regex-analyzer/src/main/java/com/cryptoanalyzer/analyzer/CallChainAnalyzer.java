package com.cryptoanalyzer.analyzer;

import com.cryptoanalyzer.analyzer.model.BusinessScenario;
import com.cryptoanalyzer.analyzer.model.CallChainAnalysis;
import com.cryptoanalyzer.analyzer.model.CallChainAnalysis.ChainNode;
import com.cryptoanalyzer.analyzer.model.RiskLevel;
import com.cryptoanalyzer.analyzer.model.CryptoAlgorithm;
import com.cryptoanalyzer.analyzer.support.CodeMeta;
import com.cryptoanalyzer.analyzer.support.JavaAstHelper;
import com.cryptoanalyzer.analyzer.support.LanguageCryptoApiDetector;
import com.cryptoanalyzer.analyzer.support.PythonCodeHelper;
import com.cryptoanalyzer.model.ProjectScanResult;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * 调用链分析器。
 * <p>
 * 追踪 Controller/Handler → Service → Crypto API 的调用路径，
 * 识别登录、注册、Token、加解密等业务场景。
 * </p>
 */
public class CallChainAnalyzer {

    private static final Pattern CRYPTO_BODY_PATTERN = Pattern.compile(
            "(?i)(encrypt|decrypt|digest|hash|md5|sha|bcrypt|cipher|jwt|token|"
                    + "passwordEncoder|MessageDigest|Cipher\\.getInstance|encode|matches|"
                    + "EVP_|MD5_|AES_|RSA_|BCryptHashPassword|argon2_|hashlib|make_password|"
                    + "check_password|generate_password_hash|Fernet|AES\\.new)"
    );

    public List<CallChainAnalysis> analyze(ProjectScanResult scanResult,
                                           Map<Path, List<CodeMeta.ClassMeta>> projectMeta) {
        List<CallChainAnalysis> results = new ArrayList<>();
        List<CodeMeta.ClassMeta> controllers = new ArrayList<>();
        controllers.addAll(JavaAstHelper.findControllers(projectMeta));
        controllers.addAll(PythonCodeHelper.findControllers(projectMeta));

        for (CodeMeta.ClassMeta controller : controllers) {
            for (CodeMeta.MethodMeta controllerMethod : controller.getMethods()) {
                BusinessScenario scenario = BusinessScenario.inferFromName(
                        controllerMethod.getMethodName());
                if (scenario == BusinessScenario.OTHER) {
                    scenario = BusinessScenario.inferFromName(controller.getClassName());
                }

                if (containsCryptoUsage(controllerMethod)) {
                    results.add(buildDirectCryptoChain(controller, controllerMethod, scenario));
                    continue;
                }

                for (String call : controllerMethod.getMethodCalls()) {
                    Optional<CodeMeta.ClassMeta> serviceOpt = findCalledService(call, projectMeta);
                    if (serviceOpt.isEmpty()) {
                        serviceOpt = PythonCodeHelper.findClassByName(projectMeta, call);
                    }
                    if (serviceOpt.isEmpty()) {
                        serviceOpt = JavaAstHelper.findClassByName(projectMeta, call);
                    }
                    if (serviceOpt.isPresent()) {
                        CodeMeta.ClassMeta service = serviceOpt.get();
                        Optional<CodeMeta.MethodMeta> serviceMethod = findMatchingMethod(service, call, scenario);
                        if (serviceMethod.isPresent() && containsCryptoUsage(serviceMethod.get())) {
                            results.add(buildControllerServiceChain(
                                    controller, controllerMethod, service, serviceMethod.get(), scenario));
                        } else if (containsCryptoInClass(service)) {
                            results.add(buildControllerServiceChain(
                                    controller, controllerMethod, service,
                                    service.getMethods().isEmpty() ? null : service.getMethods().get(0),
                                    scenario));
                        }
                    }
                }

                for (String fieldType : controller.getFieldTypes()) {
                    String serviceName = extractSimpleName(fieldType);
                    Optional<CodeMeta.ClassMeta> serviceOpt = JavaAstHelper.findClassByName(projectMeta, serviceName);
                    if (serviceOpt.isPresent() && hasCryptoFieldOrMethod(serviceOpt.get())) {
                        results.add(buildInjectedServiceChain(
                                controller, controllerMethod, serviceOpt.get(), scenario));
                    }
                }
            }
        }

        for (List<CodeMeta.ClassMeta> metas : projectMeta.values()) {
            for (CodeMeta.ClassMeta meta : metas) {
                if (meta.getLayerType() == CodeMeta.LayerType.CRYPTO_UTIL) {
                    for (CodeMeta.MethodMeta method : meta.getMethods()) {
                        if (containsCryptoUsage(method)) {
                            BusinessScenario scenario = BusinessScenario.inferFromName(method.getMethodName());
                            results.add(buildCryptoUtilChain(meta, method, scenario));
                        }
                    }
                }
            }
        }

        return deduplicateChains(results);
    }

    private CallChainAnalysis buildDirectCryptoChain(CodeMeta.ClassMeta controller,
                                                      CodeMeta.MethodMeta method,
                                                      BusinessScenario scenario) {
        List<ChainNode> chain = List.of(
                new ChainNode("Controller", controller.getClassName(), method.getMethodName(),
                        controller.getFilePath(), method.getBeginLine())
        );
        String cryptoApi = extractCryptoApi(controller, method, method.getBodyText());
        RiskLevel risk = assessChainRisk(controller, method, method.getBodyText(), scenario);
        return new CallChainAnalysis(scenario, chain, cryptoApi, risk,
                "Controller/Handler 层直接调用加密 API");
    }

    private CallChainAnalysis buildControllerServiceChain(CodeMeta.ClassMeta controller,
                                                           CodeMeta.MethodMeta controllerMethod,
                                                           CodeMeta.ClassMeta service,
                                                           CodeMeta.MethodMeta serviceMethod,
                                                           BusinessScenario scenario) {
        List<ChainNode> chain = new ArrayList<>();
        chain.add(new ChainNode("Controller", controller.getClassName(),
                controllerMethod.getMethodName(), controller.getFilePath(),
                controllerMethod.getBeginLine()));
        chain.add(new ChainNode("Service", service.getClassName(),
                serviceMethod != null ? serviceMethod.getMethodName() : "*",
                service.getFilePath(),
                serviceMethod != null ? serviceMethod.getBeginLine() : 0));

        String body = serviceMethod != null ? serviceMethod.getBodyText() : "";
        String cryptoApi = extractCryptoApi(service, serviceMethod, body);
        RiskLevel risk = assessChainRisk(service, serviceMethod, body, scenario);
        return new CallChainAnalysis(scenario, chain, cryptoApi, risk,
                "Controller/Handler → Service 调用链涉及加密操作");
    }

    private CallChainAnalysis buildInjectedServiceChain(CodeMeta.ClassMeta controller,
                                                         CodeMeta.MethodMeta controllerMethod,
                                                         CodeMeta.ClassMeta service,
                                                         BusinessScenario scenario) {
        List<ChainNode> chain = List.of(
                new ChainNode("Controller", controller.getClassName(),
                        controllerMethod.getMethodName(), controller.getFilePath(),
                        controllerMethod.getBeginLine()),
                new ChainNode("Service", service.getClassName(), "(injected)",
                        service.getFilePath(), 0)
        );
        String cryptoApi = "注入的 " + service.getClassName();
        return new CallChainAnalysis(scenario, chain, cryptoApi, RiskLevel.MEDIUM,
                "Controller/Handler 注入的 Service 含加密逻辑");
    }

    private CallChainAnalysis buildCryptoUtilChain(CodeMeta.ClassMeta meta, CodeMeta.MethodMeta method,
                                                    BusinessScenario scenario) {
        List<ChainNode> chain = List.of(
                new ChainNode("CryptoUtil", meta.getClassName(), method.getMethodName(),
                        meta.getFilePath(), method.getBeginLine())
        );
        String cryptoApi = extractCryptoApi(meta, method, method.getBodyText());
        RiskLevel risk = assessChainRisk(meta, method, method.getBodyText(), scenario);
        return new CallChainAnalysis(scenario, chain, cryptoApi, risk,
                "加密工具类方法");
    }

    private boolean containsCryptoUsage(CodeMeta.MethodMeta method) {
        return CRYPTO_BODY_PATTERN.matcher(method.getBodyText()).find();
    }

    private boolean containsCryptoInClass(CodeMeta.ClassMeta classMeta) {
        return classMeta.getMethods().stream().anyMatch(this::containsCryptoUsage);
    }

    private boolean hasCryptoFieldOrMethod(CodeMeta.ClassMeta classMeta) {
        boolean cryptoField = classMeta.getFieldTypes().stream()
                .anyMatch(f -> f.toLowerCase().contains("password")
                        || f.toLowerCase().contains("cipher")
                        || f.toLowerCase().contains("jwt")
                        || f.toLowerCase().contains("encoder"));
        return cryptoField || containsCryptoInClass(classMeta);
    }

    private Optional<CodeMeta.ClassMeta> findCalledService(String methodCall,
                                                            Map<Path, List<CodeMeta.ClassMeta>> projectMeta) {
        for (List<CodeMeta.ClassMeta> metas : projectMeta.values()) {
            for (CodeMeta.ClassMeta meta : metas) {
                if (meta.getLayerType() == CodeMeta.LayerType.SERVICE
                        || meta.getLayerType() == CodeMeta.LayerType.CRYPTO_UTIL) {
                    for (CodeMeta.MethodMeta method : meta.getMethods()) {
                        if (method.getMethodName().equals(methodCall)) {
                            return Optional.of(meta);
                        }
                    }
                }
            }
        }
        return Optional.empty();
    }

    private Optional<CodeMeta.MethodMeta> findMatchingMethod(CodeMeta.ClassMeta service, String call,
                                                            BusinessScenario scenario) {
        return service.getMethods().stream()
                .filter(m -> m.getMethodName().equals(call)
                        || BusinessScenario.inferFromName(m.getMethodName()) == scenario)
                .findFirst();
    }

    private String extractSimpleName(String type) {
        String name = type.replace("Impl", "").replace("*", "").replace("&", "").trim();
        int lastSep = Math.max(name.lastIndexOf('.'), name.lastIndexOf("::"));
        return lastSep >= 0 ? name.substring(lastSep + (name.charAt(lastSep) == ':' ? 2 : 1)) : name;
    }

    private String extractCryptoApi(CodeMeta.ClassMeta classMeta, CodeMeta.MethodMeta method, String body) {
        if (method != null && classMeta != null) {
            var detections = LanguageCryptoApiDetector.detect(classMeta, method);
            if (!detections.isEmpty()) {
                return detections.get(0).apiName();
            }
        }
        if (body.contains("BCryptPasswordEncoder") || body.contains("passwordEncoder")
                || body.contains("BCryptHashPassword") || body.contains("bcrypt.hashpw")
                || body.contains("make_password") || body.contains("generate_password_hash")) {
            return "BCrypt";
        }
        if (body.contains("Cipher.getInstance") || body.contains("EVP_EncryptInit")
                || body.contains("AES.new") || body.contains("Fernet")) {
            return "Cipher";
        }
        if (body.contains("Jwts") || body.contains("jwt_encode")
                || body.contains("jwt.encode") || body.contains("jwt.decode")) {
            return "JWT";
        }
        return "Crypto API";
    }

    private RiskLevel assessChainRisk(CodeMeta.ClassMeta classMeta, CodeMeta.MethodMeta method,
                                      String body, BusinessScenario scenario) {
        String lower = body == null ? "" : body.toLowerCase();
        boolean weakAlgo = false;
        if (method != null && classMeta != null) {
            weakAlgo = LanguageCryptoApiDetector.detect(classMeta, method).stream()
                    .anyMatch(d -> d.algorithm() == CryptoAlgorithm.MD5
                            || d.algorithm() == CryptoAlgorithm.DES
                            || d.algorithm() == CryptoAlgorithm.DES3
                            || d.algorithm() == CryptoAlgorithm.SHA1);
        }
        if (weakAlgo || lower.contains("/ecb/") || lower.contains("_ecb") || lower.contains("mode_ecb")) {
            return RiskLevel.HIGH;
        }
        if (lower.contains("hardcoded") || (body != null && body.matches(".*[\"'][^\"']{8,}[\"'].*"))) {
            return RiskLevel.CRITICAL;
        }
        if (scenario == BusinessScenario.LOGIN || scenario == BusinessScenario.REGISTER) {
            if (weakAlgo) {
                return RiskLevel.HIGH;
            }
        }
        if (lower.contains("bcrypt") || lower.contains("scrypt") || lower.contains("argon2")) {
            return RiskLevel.INFO;
        }
        return RiskLevel.MEDIUM;
    }

    private List<CallChainAnalysis> deduplicateChains(List<CallChainAnalysis> chains) {
        return chains.stream().distinct().toList();
    }
}
