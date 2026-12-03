package com.mapper;

import com.entity.EvalReportRecord;
import org.apache.ibatis.annotations.Delete;
import org.apache.ibatis.annotations.Insert;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;

public interface EvalReportMapper {
    @org.apache.ibatis.annotations.Update("UPDATE sys_user SET report_sequence=report_sequence+1 WHERE id=${@com.security.UserContext@ownerId()}")
    int incrementReportSequence();

    @Select("SELECT report_sequence FROM sys_user WHERE id=${@com.security.UserContext@ownerId()}")
    int currentReportSequence();

    @Insert("INSERT INTO eval_report(owner_id,task_id,report_number, report_content, conclusion, risk_count, create_time) " +
            "VALUES(${@com.security.UserContext@ownerId()},#{taskId},#{reportNumber}, #{reportContent}, #{conclusion}, #{riskCount}, NOW())")
    int insert(EvalReportRecord record);

    @Select("SELECT id, task_id, report_number, report_content, conclusion, risk_count, create_time " +
            "FROM (SELECT * FROM eval_report WHERE owner_id=${@com.security.UserContext@ownerId()}) eval_report WHERE task_id = #{taskId}")
    EvalReportRecord selectByTaskId(@Param("taskId") Integer taskId);

    @Select("SELECT id, task_id, report_number, conclusion, risk_count, create_time FROM eval_report WHERE task_id=#{taskId} AND owner_id=${@com.security.UserContext@ownerId()}")
    EvalReportRecord selectSummaryByTaskId(@Param("taskId") Integer taskId);

    @Select("SELECT display_number FROM (SELECT t.id AS task_id, " +
            "ROW_NUMBER() OVER (ORDER BY r.report_number IS NULL, r.report_number, t.id) AS display_number " +
            "FROM eval_task t LEFT JOIN eval_report r ON r.task_id=t.id AND r.owner_id=t.owner_id " +
            "WHERE t.owner_id=${@com.security.UserContext@ownerId()} AND t.task_status=2) numbered WHERE task_id=#{taskId}")
    Integer selectDisplayReportNumber(@Param("taskId") Integer taskId);

    @Delete("DELETE FROM eval_report WHERE task_id = #{taskId} AND owner_id=${@com.security.UserContext@ownerId()}")
    int deleteByTaskId(@Param("taskId") Integer taskId);
}
