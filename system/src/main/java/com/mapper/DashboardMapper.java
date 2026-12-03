package com.mapper;

import com.entity.DashboardStat;
import org.apache.ibatis.annotations.Select;

public interface DashboardMapper {
    String OWNER = "bs.owner_id="+"${@com.security.UserContext@ownerId()}";
    String ELIGIBLE = "bs.system_type=1 AND bs.access_status=1 AND bs.code IS NOT NULL AND TRIM(bs.code)<>'' "
            + "AND EXISTS (SELECT 1 FROM eval_task t WHERE t.system_id=bs.id AND t.owner_id=bs.owner_id AND t.task_status=2)";
    String GROUPS = "(SELECT bs.owner_id,TRIM(bs.system_name) name FROM biz_system bs WHERE " + OWNER
            + " AND " + ELIGIBLE + " GROUP BY bs.owner_id,TRIM(bs.system_name)) assessed";
    @Select("SELECT "
            + "(SELECT COUNT(DISTINCT TRIM(bs.system_name)) FROM biz_system bs WHERE " + OWNER + " AND bs.system_type=1) systemTotal, "
            + "(SELECT COUNT(*) FROM risk_alarm WHERE owner_id="+"${@com.security.UserContext@ownerId()} AND risk_level=1 AND handle_status=0) highRiskTotal, "
            + "(SELECT COUNT(*) FROM eval_task WHERE owner_id="+"${@com.security.UserContext@ownerId()} AND DATE_FORMAT(create_time,'%Y-%m')=DATE_FORMAT(NOW(),'%Y-%m')) taskTotal, "
            + "(SELECT CONCAT(COALESCE(ROUND(100.0 * SUM(CASE WHEN NOT EXISTS ("
            + "SELECT 1 FROM biz_system s JOIN risk_alarm r ON r.system_id=s.id AND r.owner_id=s.owner_id "
            + "WHERE s.owner_id=assessed.owner_id AND s.system_type=1 AND TRIM(s.system_name)=assessed.name "
            + "AND (r.handle_status IS NULL OR r.handle_status NOT IN (1,2))) THEN 1 ELSE 0 END)/NULLIF(COUNT(*),0),0),0),'%') "
            + "FROM " + GROUPS + ") complianceRate")
    DashboardStat getDashboardStat();
}
