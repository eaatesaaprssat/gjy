package com.service;

import com.entity.RiskAlarm;
import com.mapper.RiskAlarmMapper;
import com.mapper.BizSystemMapper;
import com.util.UploadStorageUtil;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Comparator;
import java.math.BigInteger;

@Service
public class RiskAlarmService {

    @Autowired
    private RiskAlarmMapper riskAlarmMapper;

    @Autowired
    private BizSystemMapper bizSystemMapper;

    public List<RiskAlarm> getAlarmList(Integer handleStatus, Integer riskLevel) {
        if (handleStatus == null && riskLevel == null) {
            return sortByLocation(riskAlarmMapper.selectAllWithJoin());
        }
        return sortByLocation(riskAlarmMapper.selectByFilter(handleStatus, riskLevel, null, null));
    }

    public List<Map<String,Object>> getSystemSummary(Integer status, Integer level) {
        return riskAlarmMapper.selectSystemSummary(status, level);
    }

    public List<Map<String,Object>> getTaskSummary(Integer systemId, Integer status, Integer level) {
        return riskAlarmMapper.selectTaskSummary(systemId, status, level);
    }

    public List<RiskAlarm> getSystemAlarms(Integer status, Integer level, Integer systemId, Integer taskId) {
        return sortByLocation(riskAlarmMapper.selectByFilter(status, level, systemId, taskId));
    }

    private List<RiskAlarm> sortByLocation(List<RiskAlarm> alarms) {
        return restoreLocations(alarms).stream().sorted(Comparator
                .comparing((RiskAlarm alarm) -> alarm.getRiskLocation().isEmpty())
                .thenComparing(alarm -> {
                    String location = alarm.getRiskLocation();
                    int separator = location.lastIndexOf(':');
                    return separator < 0 ? "" : location.substring(0, separator);
                })
                .thenComparing(alarm -> {
                    String location = alarm.getRiskLocation();
                    int separator = location.lastIndexOf(':');
                    return separator < 0 ? BigInteger.ZERO : new BigInteger(location.substring(separator + 1));
                })
                .thenComparing(RiskAlarm::getId, Comparator.nullsLast(Comparator.naturalOrder())))
                .toList();
    }

    public RiskAlarm getAlarmById(Integer id) {
        RiskAlarm alarm = riskAlarmMapper.selectById(id);
        if (alarm != null) restoreLocations(List.of(alarm));
        return alarm;
    }

    private List<RiskAlarm> restoreLocations(List<RiskAlarm> alarms) {
        Map<Integer, List<RiskAlarm>> bySystem = new HashMap<>();
        for (RiskAlarm alarm : alarms) {
            if (alarm.getRiskDesc() != null && alarm.getRiskDesc().contains("[CrySL/")
                    && !alarm.getRiskLocation().contains(".java:")) {
                bySystem.computeIfAbsent(alarm.getSystemId(), ignored -> new java.util.ArrayList<>()).add(alarm);
            }
        }
        bySystem.forEach((id, items) -> {
            var system = bizSystemMapper.selectSystemById(id);
            if (system == null || system.getCode() == null) return;
            try {
                CommercialCryptoSastService.restoreSourceLocations(
                        UploadStorageUtil.resolveAbsolutePath(system.getCode()), items);
            } catch (java.io.IOException | IllegalArgumentException | SecurityException exception) {
                org.slf4j.LoggerFactory.getLogger(RiskAlarmService.class)
                        .debug("无法恢复业务系统 {} 的Java源码位置", id, exception);
            }
        });
        return alarms;
    }

    public Map<String, Integer> getStatSummary() {
        Map<String, Integer> stat = new HashMap<>();
        stat.put("pending", safeCount(riskAlarmMapper.countPending()));
        stat.put("handled", safeCount(riskAlarmMapper.countHandled()));
        stat.put("ignored", safeCount(riskAlarmMapper.countIgnored()));
        stat.put("highPending", safeCount(riskAlarmMapper.getHighRiskTotal()));
        return stat;
    }

    public Map<String, Integer> getStatSummary(Integer systemId, Integer taskId) {
        if (systemId == null) return getStatSummary();
        Map<String, Object> counts = riskAlarmMapper.selectSystemStat(systemId, taskId);
        Map<String, Integer> stat = new HashMap<>();
        for (String field : List.of("pending", "handled", "ignored", "highPending")) {
            Object value = counts == null ? null : counts.get(field);
            stat.put(field, value instanceof Number ? ((Number) value).intValue() : 0);
        }
        return stat;
    }

    public int handleAlarm(Integer id, Integer handleStatus, String handleRemark) {
        if (!Integer.valueOf(1).equals(handleStatus) && !Integer.valueOf(2).equals(handleStatus))
            throw new IllegalArgumentException("处置状态无效");
        if (Integer.valueOf(2).equals(handleStatus) && !List.of("误报", "系统需要").contains(handleRemark == null ? "" : handleRemark))
            throw new IllegalArgumentException("请选择忽略原因：误报或系统需要");
        RiskAlarm alarm = new RiskAlarm();
        alarm.setId(id);
        alarm.setHandleStatus(handleStatus);
        alarm.setHandleRemark(handleRemark);
        return riskAlarmMapper.updateHandle(alarm);
    }

    public int batchHandle(List<Integer> ids, Integer handleStatus, String handleRemark) {
        int rows = 0;
        for (Integer id : ids) {
            rows += handleAlarm(id, handleStatus, handleRemark);
        }
        return rows;
    }

    public int deleteAlarm(Integer id) {
        int rows = riskAlarmMapper.deleteById(id);

        return rows;
    }

    public int batchDelete(List<Integer> ids) {
        int rows = riskAlarmMapper.batchDelete(ids);

        return rows;
    }

    private int safeCount(Integer count) {
        return count == null ? 0 : count;
    }
}
