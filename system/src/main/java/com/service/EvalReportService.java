package com.service;

import com.entity.EvalReport;
import com.entity.EvalReportRecord;
import com.entity.EvalTask;
import com.entity.RiskAlarm;
import com.mapper.EvalReportMapper;
import com.mapper.EvalTaskMapper;
import com.mapper.RiskAlarmMapper;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.List;

@Service
public class EvalReportService {

    @Autowired
    private EvalTaskMapper evalTaskMapper;
    @Autowired
    private RiskAlarmMapper riskAlarmMapper;
    @Autowired
    private EvalReportMapper evalReportMapper;

    public List<EvalReport> getReportList() {
        List<EvalReport> reports = new ArrayList<>();
        for (EvalTask task : evalTaskMapper.selectAllTask()) {
            if (task.getTaskStatus() != null && task.getTaskStatus() == 2) {
                reports.add(buildReportSummary(task));
            }
        }
        reports.sort(java.util.Comparator.comparing(EvalReport::getReportNumber, java.util.Comparator.nullsLast(Integer::compareTo))
                .thenComparing(EvalReport::getTaskId));
        for (int index = 0; index < reports.size(); index++) {
            reports.get(index).setReportNumber(index + 1);
        }
        return reports;
    }

    public EvalReport getReportDetail(Integer taskId) {
        EvalTask task = evalTaskMapper.selectTaskById(taskId);
        if (task == null || task.getTaskStatus() == null || task.getTaskStatus() != 2) {
            return null;
        }
        EvalReport report = buildReportSummary(task);
        report.setReportNumber(evalReportMapper.selectDisplayReportNumber(taskId));
        report.setRiskList(riskAlarmMapper.selectByTaskId(taskId));
        EvalReportRecord record = evalReportMapper.selectByTaskId(taskId);
        if (record != null) {
            report.setReportContent(record.getReportContent());
            boolean readingNotes = false;
            if (record.getReportContent() != null) {
                for (String line : record.getReportContent().split("\\R")) {
                    if ("# 测评执行说明".equals(line)) { readingNotes = true; continue; }
                    if (readingNotes && line.startsWith("# ")) break;
                    if (readingNotes && line.startsWith("- ")) report.getEvaluationNotes().add(line.substring(2));
                }
            }
            if (record.getConclusion() != null) {
                report.setConclusion(record.getConclusion());
            }
        }
        return report;
    }

    public MapStat getReportStat() {
        List<EvalReport> reports = getReportList();
        int total = reports.size();
        int passCount = 0;
        int totalRisk = 0;
        for (EvalReport r : reports) {
            if ("合规".equals(r.getConclusion())) {
                passCount++;
            }
            totalRisk += r.getRiskCount() != null ? r.getRiskCount() : 0;
        }
        MapStat stat = new MapStat();
        stat.total = total;
        stat.passCount = passCount;
        stat.riskCount = totalRisk;
        stat.passRate = total == 0 ? "0%" : String.format("%.0f%%", passCount * 100.0 / total);
        return stat;
    }

    private EvalReport buildReportSummary(EvalTask task) {
        List<RiskAlarm> risks = riskAlarmMapper.selectByTaskId(task.getId());
        int high = 0, mid = 0, low = 0, unhandled = 0;
        for (RiskAlarm r : risks) {
            if (r.getRiskLevel() != null) {
                switch (r.getRiskLevel()) {
                    case 1 -> high++;
                    case 2 -> mid++;
                    case 3 -> low++;
                    default -> {}
                }
            }
            if (r.getHandleStatus() != null && r.getHandleStatus() == 0) {
                unhandled++;
            }
        }
        EvalReport report = new EvalReport();
        report.setTaskId(task.getId());
        report.setTaskName(task.getTaskName());
        report.setSystemId(task.getSystemId());
        if (task.getBizSystem() != null) {
            report.setSystemName(task.getBizSystem().getSystemName());
            report.setCodeLanguages(task.getBizSystem().getCodeLanguages());
        }
        report.setCreateTime(task.getCreateTime());
        report.setFinishTime(task.getFinishTime());
        report.setRiskCount(risks.size());
        report.setHighCount(high);
        report.setMidCount(mid);
        report.setLowCount(low);
        report.setUnhandledCount(unhandled);
        report.setConclusion(risks.isEmpty() ? "合规" : "存在风险");
        EvalReportRecord stored = evalReportMapper.selectSummaryByTaskId(task.getId());
        if (stored != null) {
            report.setReportNumber(stored.getReportNumber());
            if (stored.getConclusion() != null) report.setConclusion(stored.getConclusion());
        }
        return report;
    }

    public static class MapStat {
        public int total;
        public int passCount;
        public int riskCount;
        public String passRate;

        public int getTotal() {
            return total;
        }

        public int getPassCount() {
            return passCount;
        }

        public int getRiskCount() {
            return riskCount;
        }

        public String getPassRate() {
            return passRate;
        }
    }
}
