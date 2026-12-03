import com.cryptoanalyzer.analyzer.model.CryptoResult;
import com.cryptoanalyzer.pipeline.AnalysisPipeline;
import com.cryptoanalyzer.pipeline.PipelineResult;
import com.cryptoanalyzer.report.ReportGenerator;


public class Test {
    public static void main(String[] args) {
        // 构建分析流水线，指定输出markdown报告
        AnalysisPipeline pipeline = AnalysisPipeline.builder()
                .reportFormat(ReportGenerator.Format.MARKDOWN)
                .build();
        // 传入待分析代码目录
        PipelineResult result = pipeline.run("C:\\Users\\郭俊义\\Desktop\\数据安全与密码应用安全测评系统\\7.1静态模块调研\\test_code\\Encrypted-Chat-System-main");
        // 获取密码相关分析结果
        CryptoResult crypto = result.getCryptoResult();
        // 打印完整分析报告
        System.out.println(result.getReport());
    }
}