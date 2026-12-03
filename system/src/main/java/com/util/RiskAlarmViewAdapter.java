package com.util;

import com.entity.RiskAlarm;
import jakarta.servlet.http.HttpServletRequest;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Bridge for exploded deployments that reload JSPs before their Spring controllers. */
public final class RiskAlarmViewAdapter {
    private RiskAlarmViewAdapter() {}

    public static void adaptLegacyList(HttpServletRequest request) {
        if (request.getAttribute("systems") != null || request.getAttribute("systemId") != null
                || !(request.getAttribute("alarmList") instanceof List<?> alarms)) return;
        String selected = request.getParameter("systemId");
        if (selected != null && !selected.matches("[0-9]{1,10}")) selected = null;
        var detail = new ArrayList<RiskAlarm>();
        Map<Integer,Map<String,Object>> groups = new LinkedHashMap<>();
        var date = new SimpleDateFormat("yyyy-MM-dd HH:mm");
        for (Object entry : alarms) {
            if (!(entry instanceof RiskAlarm alarm)) continue;
            int id = alarm.getSystemId() == null ? 0 : alarm.getSystemId();
            if (selected != null && !selected.isBlank()) {
                if (Integer.toString(id).equals(selected)) detail.add(alarm);
                continue;
            }
            var row = groups.computeIfAbsent(id, key -> {
                Map<String,Object> summary = new LinkedHashMap<>();
                summary.put("systemId", key);
                summary.put("systemName", alarm.getSystemName());
                summary.put("latestTime", alarm.getCreateTime() == null ? null : date.format(alarm.getCreateTime()));
                for (String field : List.of("riskCount","highCount","mediumCount","lowCount")) summary.put(field, 0);
                return summary;
            });
            row.put("riskCount", (int)row.get("riskCount")+1);
            String level = switch (alarm.getRiskLevel() == null ? 0 : alarm.getRiskLevel()) {
                case 1 -> "highCount"; case 2 -> "mediumCount"; case 3 -> "lowCount"; default -> null;
            };
            if (level != null) row.put(level, (int)row.get(level)+1);
        }
        if (selected != null && !selected.isBlank()) {
            request.setAttribute("systemId", selected);
            request.setAttribute("alarmList", detail);
        } else {
            request.setAttribute("systems", groups.values());
        }
    }
}

