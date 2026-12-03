package com.cryptoanalyzer.analyzer;

import com.cryptoanalyzer.model.ProjectScanResult;

/**
 * 分析器接口 —— Analyzer 层的统一契约。
 * <p>
 * Scanner 层产出 {@link ProjectScanResult} 后，由 Analyzer 层实现类
 * 对匹配结果进行语义分析、数据流追踪、调用链分析等深度处理。
 * </p>
 * <p>
 * 后续实现示例：{@code PasswordFlowAnalyzer}、{@code CryptoAlgorithmAnalyzer} 等。
 * </p>
 */
public interface Analyzer {

    /**
     * 对扫描结果进行分析。
     *
     * @param scanResult Scanner 层输出的项目扫描结果
     * @return 分析结果（具体类型由实现类定义）
     */
    AnalysisResult analyze(ProjectScanResult scanResult);

    /**
     * 分析器名称，用于日志和报告标识。
     */
    String getName();
}
