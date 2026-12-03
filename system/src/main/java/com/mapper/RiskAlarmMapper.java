package com.mapper;

import com.entity.RiskAlarm;
import com.entity.RiskDistribution;
import org.apache.ibatis.annotations.Delete;
import org.apache.ibatis.annotations.Insert;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;
import org.apache.ibatis.annotations.Update;

import java.util.List;
import java.util.Map;

public interface RiskAlarmMapper {
    // 查询待处置高危风险数（risk_level=1代表高危，handle_status=0未处置）
    @Select("SELECT COUNT(*) FROM (SELECT * FROM risk_alarm WHERE owner_id=${@com.security.UserContext@ownerId()}) risk_alarm WHERE risk_level = 1 AND handle_status = 0")
    Integer getHighRiskTotal();

    // 查询未处置风险告警列表（关联业务系统名称）
    @Select("SELECT ra.*, bs.system_name FROM (SELECT * FROM risk_alarm WHERE owner_id=${@com.security.UserContext@ownerId()}) ra LEFT JOIN (SELECT * FROM biz_system WHERE owner_id=${@com.security.UserContext@ownerId()}) bs ON ra.system_id = bs.id WHERE ra.handle_status = 0")
    List<RiskAlarm> getUnDisposedRiskAlerts();

    // 查询风险等级分布（转换数字等级为中文名称）
    @Select("SELECT " +
            "CASE risk_level " +
            "   WHEN 1 THEN '高危风险' " +
            "   WHEN 2 THEN '中危风险' " +
            "   WHEN 3 THEN '低危风险' " +
            "   ELSE '其他风险' " +
            "END as name, " +
            "COUNT(*) as value " +
            "FROM (SELECT * FROM risk_alarm WHERE owner_id=${@com.security.UserContext@ownerId()}) risk_alarm WHERE handle_status = 0 GROUP BY risk_level")
    List<RiskDistribution> getRiskDistribution();

    // 批量插入风险告警
    @Insert("<script>" +
            "INSERT INTO risk_alarm(owner_id,system_id,task_id,risk_type,risk_level,risk_desc,handle_status,create_time) " +
            "VALUES " +
            "<foreach collection='list' item='item' separator=','>" +
            "(${@com.security.UserContext@ownerId()},#{item.systemId},#{item.taskId},#{item.riskType},#{item.riskLevel},#{item.riskDesc},#{item.handleStatus},#{item.createTime})" +
            "</foreach>" +
            "</script>")
    int batchInsertRisk(@Param("list") List<RiskAlarm> riskList);

    // 单条删除风险告警
    @Delete("DELETE FROM risk_alarm WHERE id = #{id} AND owner_id=${@com.security.UserContext@ownerId()}")
    int deleteById(@Param("id") Integer id);

    // 批量删除风险告警（多id逗号分隔）
    @Delete("<script>" +
            "DELETE FROM risk_alarm WHERE id IN " +
            "<foreach collection='idList' item='id' open='(' separator=',' close=')'>" +
            "#{id}" +
            "</foreach>" +
            " AND owner_id=${@com.security.UserContext@ownerId()} AND owner_id=${@com.security.UserContext@ownerId()}</script>")
    int batchDelete(@Param("idList") List<Integer> idList);

    @Select("SELECT ra.*, bs.system_name, et.task_name FROM (SELECT * FROM risk_alarm WHERE owner_id=${@com.security.UserContext@ownerId()}) ra " +
            "LEFT JOIN (SELECT * FROM biz_system WHERE owner_id=${@com.security.UserContext@ownerId()}) bs ON ra.system_id = bs.id " +
            "LEFT JOIN (SELECT * FROM eval_task WHERE owner_id=${@com.security.UserContext@ownerId()}) et ON ra.task_id = et.id " +
            "ORDER BY ra.create_time DESC")
    List<RiskAlarm> selectAllWithJoin();

    String RISK_FILTERS =
            "<if test='handleStatus != null'> AND ra.handle_status = #{handleStatus} </if>" +
            "<if test='riskLevel != null'> AND ra.risk_level = #{riskLevel} </if>";

    @Select("<script>SELECT COALESCE(ra.system_id,0) AS systemId, bs.system_name AS systemName, " +
            "(SELECT COUNT(*) FROM eval_task t WHERE t.system_id=ra.system_id AND t.owner_id=${@com.security.UserContext@ownerId()}) AS taskCount, " +
            "COUNT(*) AS riskCount, SUM(CASE WHEN ra.risk_level=1 THEN 1 ELSE 0 END) AS highCount, " +
            "SUM(CASE WHEN ra.risk_level=2 THEN 1 ELSE 0 END) AS mediumCount, " +
            "SUM(CASE WHEN ra.risk_level=3 THEN 1 ELSE 0 END) AS lowCount, DATE_FORMAT(MAX(ra.create_time),'%Y-%m-%d %H:%i') AS latestTime " +
            "FROM (SELECT * FROM risk_alarm WHERE owner_id=${@com.security.UserContext@ownerId()}) ra LEFT JOIN (SELECT * FROM biz_system WHERE owner_id=${@com.security.UserContext@ownerId()}) bs ON ra.system_id=bs.id WHERE 1=1 " + RISK_FILTERS +
            "GROUP BY ra.system_id, bs.system_name ORDER BY highCount DESC, riskCount DESC, systemId</script>")
    List<java.util.Map<String,Object>> selectSystemSummary(@Param("handleStatus") Integer handleStatus,
                                                           @Param("riskLevel") Integer riskLevel);

    @Select("<script>SELECT taskId, MAX(taskName) AS taskName, SUM(riskCount) AS riskCount, " +
            "SUM(highCount) AS highCount, SUM(mediumCount) AS mediumCount, SUM(lowCount) AS lowCount, " +
            "DATE_FORMAT(MAX(latestTime),'%Y-%m-%d %H:%i') AS latestTime FROM (" +
            "SELECT t.id AS taskId, t.task_name AS taskName, 0 AS riskCount, " +
            "0 AS highCount, 0 AS mediumCount, 0 AS lowCount, NULL AS latestTime, t.create_time AS taskCreateTime FROM eval_task t " +
            "WHERE t.owner_id=${@com.security.UserContext@ownerId()} AND COALESCE(t.system_id,0)=#{systemId} UNION ALL " +
            "SELECT COALESCE(ra.task_id,0), NULL, COUNT(*), " +
            "SUM(CASE WHEN ra.risk_level=1 THEN 1 ELSE 0 END), " +
            "SUM(CASE WHEN ra.risk_level=2 THEN 1 ELSE 0 END), " +
            "SUM(CASE WHEN ra.risk_level=3 THEN 1 ELSE 0 END), MAX(ra.create_time), NULL " +
            "FROM risk_alarm ra WHERE ra.owner_id=${@com.security.UserContext@ownerId()} " +
            "AND COALESCE(ra.system_id,0)=#{systemId} " + RISK_FILTERS + " GROUP BY ra.task_id" +
            ") groups_by_task GROUP BY taskId ORDER BY MIN(taskCreateTime) IS NULL ASC, MIN(taskCreateTime) ASC, taskId ASC</script>")
    List<Map<String,Object>> selectTaskSummary(@Param("systemId") Integer systemId,
            @Param("handleStatus") Integer handleStatus, @Param("riskLevel") Integer riskLevel);

    @Select("<script>SELECT ra.*, bs.system_name, et.task_name FROM (SELECT * FROM risk_alarm WHERE owner_id=${@com.security.UserContext@ownerId()}) ra " +
            "LEFT JOIN (SELECT * FROM biz_system WHERE owner_id=${@com.security.UserContext@ownerId()}) bs ON ra.system_id=bs.id LEFT JOIN (SELECT * FROM eval_task WHERE owner_id=${@com.security.UserContext@ownerId()}) et ON ra.task_id=et.id " +
            "WHERE 1=1 <if test='systemId != null'>AND COALESCE(ra.system_id,0)=#{systemId} </if>" +
            "<if test='taskId != null'> AND COALESCE(ra.task_id,0)=#{taskId} </if>" + RISK_FILTERS + "ORDER BY ra.create_time DESC, ra.id DESC</script>")
    List<RiskAlarm> selectByFilter(@Param("handleStatus") Integer handleStatus,
                                   @Param("riskLevel") Integer riskLevel, @Param("systemId") Integer systemId, @Param("taskId") Integer taskId);

    @Select("SELECT ra.*, bs.system_name, et.task_name FROM (SELECT * FROM risk_alarm WHERE owner_id=${@com.security.UserContext@ownerId()}) ra " +
            "LEFT JOIN (SELECT * FROM biz_system WHERE owner_id=${@com.security.UserContext@ownerId()}) bs ON ra.system_id = bs.id " +
            "LEFT JOIN (SELECT * FROM eval_task WHERE owner_id=${@com.security.UserContext@ownerId()}) et ON ra.task_id = et.id " +
            "WHERE ra.id = #{id}")
    RiskAlarm selectById(@Param("id") Integer id);

    @Select("SELECT ra.*, bs.system_name FROM (SELECT * FROM risk_alarm WHERE owner_id=${@com.security.UserContext@ownerId()}) ra " +
            "LEFT JOIN (SELECT * FROM biz_system WHERE owner_id=${@com.security.UserContext@ownerId()}) bs ON ra.system_id = bs.id " +
            "WHERE ra.task_id = #{taskId} ORDER BY ra.risk_level ASC, ra.create_time DESC")
    List<RiskAlarm> selectByTaskId(@Param("taskId") Integer taskId);

    @Delete("DELETE FROM risk_alarm WHERE task_id = #{taskId} AND owner_id=${@com.security.UserContext@ownerId()}")
    int deleteByTaskId(@Param("taskId") Integer taskId);

    @Select("SELECT COUNT(*) FROM (SELECT * FROM risk_alarm WHERE owner_id=${@com.security.UserContext@ownerId()}) risk_alarm WHERE handle_status = 0")
    Integer countPending();

    @Select("SELECT COUNT(*) FROM (SELECT * FROM risk_alarm WHERE owner_id=${@com.security.UserContext@ownerId()}) risk_alarm WHERE handle_status = 1")
    Integer countHandled();

    @Select("SELECT COUNT(*) FROM (SELECT * FROM risk_alarm WHERE owner_id=${@com.security.UserContext@ownerId()}) risk_alarm WHERE handle_status = 2")
    Integer countIgnored();

    @Select("<script>SELECT COUNT(CASE WHEN handle_status=0 THEN 1 END) AS pending, " +
            "COUNT(CASE WHEN handle_status=1 THEN 1 END) AS handled, " +
            "COUNT(CASE WHEN handle_status=2 THEN 1 END) AS ignored, " +
            "COUNT(CASE WHEN handle_status=0 AND risk_level=1 THEN 1 END) AS highPending " +
            "FROM (SELECT * FROM risk_alarm WHERE owner_id=${@com.security.UserContext@ownerId()}) risk_alarm WHERE COALESCE(system_id,0)=#{systemId} " +
            "<if test='taskId != null'>AND COALESCE(task_id,0)=#{taskId}</if></script>")
    Map<String, Object> selectSystemStat(@Param("systemId") Integer systemId, @Param("taskId") Integer taskId);

    @Update("UPDATE risk_alarm SET handle_status=#{handleStatus}, handle_remark=#{handleRemark}, " +
            "handle_time=NOW() WHERE id=#{id} AND owner_id=${@com.security.UserContext@ownerId()}")
    int updateHandle(RiskAlarm alarm);

}
