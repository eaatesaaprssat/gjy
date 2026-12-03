package com.mapper;

import com.entity.EvalTask;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;
import org.apache.ibatis.annotations.Insert;
import org.apache.ibatis.annotations.Update;
import org.apache.ibatis.annotations.Delete;
import java.util.List;

public interface EvalTaskMapper {
    @Select("SELECT COUNT(*) FROM eval_task WHERE owner_id=${@com.security.UserContext@ownerId()} AND TRIM(task_name)=#{name}")
    int countSameName(@Param("name") String name);

    // 查询全部任务，关联业务系统，给关联字段起别名，适配嵌套实体
    @Select("SELECT " +
            "t.catalog_connected, t.failure_message, t.id, t.is_demo, t.system_id, t.task_name, t.task_status, t.create_user, t.create_time, t.finish_time, " +
            "s.id AS sys_id, s.system_type AS sys_type, s.system_name, s.access_status, s.code, s.code_languages AS sys_code_languages " +
            "FROM (SELECT * FROM eval_task WHERE owner_id=${@com.security.UserContext@ownerId()}) t LEFT JOIN (SELECT * FROM biz_system WHERE owner_id=${@com.security.UserContext@ownerId()}) s ON t.system_id = s.id ORDER BY t.create_time ASC, t.id ASC")
    List<EvalTask> selectAllTask();

    // 根据id查单条
    @Select("SELECT " +
            "t.catalog_connected, t.failure_message, t.id, t.is_demo, t.system_id, t.task_name, t.task_status, t.create_user, t.create_time, t.finish_time, " +
            "s.id AS sys_id, s.system_type AS sys_type, s.system_name, s.access_status, s.code, s.code_languages AS sys_code_languages " +
            "FROM (SELECT * FROM eval_task WHERE owner_id=${@com.security.UserContext@ownerId()}) t LEFT JOIN (SELECT * FROM biz_system WHERE owner_id=${@com.security.UserContext@ownerId()}) s ON t.system_id = s.id WHERE t.id = #{id}")
    EvalTask selectTaskById(@Param("id") Integer id);

    // 根据系统ID查询任务
    @Select("SELECT * FROM (SELECT * FROM eval_task WHERE owner_id=${@com.security.UserContext@ownerId()}) eval_task WHERE system_id = #{systemId}")
    List<EvalTask> selectBySystemId(@Param("systemId") Integer systemId);

    // 新增任务
    @Insert("INSERT INTO eval_task(owner_id,system_id,task_name,task_status,create_user,create_time,catalog_connected) VALUES(${@com.security.UserContext@ownerId()},#{systemId},#{taskName},0,#{createUser},NOW(),#{catalogConnected})")
    int insertTask(EvalTask task);

    @Update("UPDATE eval_task SET task_status=1, finish_time=NULL, failure_message=NULL WHERE id=#{id} AND task_status IN (0,3) AND owner_id=${@com.security.UserContext@ownerId()}")
    int startRunnableTask(@Param("id") Integer id);

    // Startup recovery: the previous application instance cannot finish these jobs.
    @Update("UPDATE eval_task SET task_status=3, finish_time=NOW() WHERE task_status=1")
    int recoverInterruptedTasks();

    @Select("SELECT * FROM eval_task WHERE id=#{id} AND owner_id=${@com.security.UserContext@ownerId()} FOR UPDATE")
    EvalTask lockTask(@Param("id") Integer id);

    // 更新任务状态、完成时间
    @Update("UPDATE eval_task SET task_status=#{taskStatus},finish_time=#{finishTime},failure_message=#{failureMessage} WHERE id=#{id} AND owner_id=${@com.security.UserContext@ownerId()}")
    int updateTaskStatus(EvalTask task);

    // 删除任务
    @Delete("DELETE FROM eval_task WHERE id=#{id} AND owner_id=${@com.security.UserContext@ownerId()}")
    int deleteTask(@Param("id") Integer id);

}
