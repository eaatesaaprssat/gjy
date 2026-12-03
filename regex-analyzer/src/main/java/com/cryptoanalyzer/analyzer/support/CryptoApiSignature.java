package com.cryptoanalyzer.analyzer.support;

import com.cryptoanalyzer.analyzer.model.CryptoAlgorithm;

import java.util.List;
import java.util.regex.Pattern;

/**
 * 某语言下识别一种加密算法所需的签名：依赖包/头文件 + 实际 API 调用形态。
 */
public record CryptoApiSignature(
        String language,
        CryptoAlgorithm algorithm,
        String family,
        List<String> importHints,
        Pattern apiPattern,
        String apiName
) {
}
