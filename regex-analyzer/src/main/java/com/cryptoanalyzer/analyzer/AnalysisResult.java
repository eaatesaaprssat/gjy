package com.cryptoanalyzer.analyzer;

import com.cryptoanalyzer.model.ProjectScanResult;

/**
 * 分析结果的基础接口。
 * <p>
 * 具体分析结果类型（如密码算法识别结果、硬编码密钥报告等）
 * 由 Analyzer 实现类定义，Report 层负责格式化输出。
 * </p>
 */
public interface AnalysisResult {

    /** 关联的原始扫描结果 */
    ProjectScanResult getScanResult();

    /** 分析器名称 */
    String getAnalyzerName();

    /** 是否存在需要关注的安全问题 */
    boolean hasFindings();
}
