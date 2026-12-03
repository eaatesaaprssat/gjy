package com.cryptoanalyzer.rules;

import com.cryptoanalyzer.analyzer.AnalysisResult;
import com.cryptoanalyzer.analyzer.model.CryptoResult;
import com.cryptoanalyzer.model.CodeMatch;
import com.cryptoanalyzer.model.FileScanResult;

import java.util.Collections;
import java.util.List;

/**
 * 规则接口 —— Rules 层的插件化契约。
 * <p>
 * 每个密码/加密算法或安全模式对应一个 Rule 实现，例如：
 * <ul>
 *   <li>{@code Md5HashRule} - 检测 MD5 哈希使用</li>
 *   <li>{@code HardcodedPasswordRule} - 检测硬编码密码</li>
 *   <li>{@code WeakCipherRule} - 检测弱加密算法（DES 等）</li>
 *   <li>{@code BcryptUsageRule} - 检测 BCrypt 正确使用情况</li>
 * </ul>
 * </p>
 * <p>
 * Rule 可通过 SPI 或服务加载机制动态注册，实现插件化扩展。
 * </p>
 */
public interface Rule {

    /**
     * 规则唯一标识符。
     */
    String getId();

    /**
     * 规则显示名称。
     */
    String getName();

    /**
     * 规则描述。
     */
    String getDescription();

    /**
     * 规则优先级，数值越小越优先执行。
     */
    default int getPriority() {
        return 100;
    }

    /**
     * 判断该规则是否适用于给定文件。
     *
     * @param fileResult 单文件扫描结果
     * @return true 表示需要对该文件执行此规则
     */
    boolean appliesTo(FileScanResult fileResult);

    /**
     * 对单条代码匹配执行规则检查。
     *
     * @param fileResult  所属文件的扫描结果
     * @param codeMatch   待检查的代码匹配项
     * @return 规则检查结果；无问题时返回 empty 或 severity=INFO 的结果
     */
    RuleResult evaluate(FileScanResult fileResult, CodeMatch codeMatch);

    /**
     * 基于 Analyzer 层 CryptoResult 做全局规则检查（可选）。
     * <p>当 Scanner 层未命中但 Analyzer 层已识别出算法使用时，由此方法补充检查。</p>
     */
    default List<RuleResult> evaluateCrypto(CryptoResult cryptoResult) {
        return Collections.emptyList();
    }

    /**
     * 规则检查完成后，可对整个分析结果做汇总（可选）。
     */
    default void onAnalysisComplete(AnalysisResult analysisResult) {
        // 默认无操作，子类按需覆盖
    }
}
