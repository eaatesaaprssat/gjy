package com.mapper;
import com.entity.BizSystem;
import org.apache.ibatis.annotations.*;
import java.util.List;

public interface BizSystemMapper {
    @Select("SELECT COUNT(*) FROM biz_system WHERE owner_id=${@com.security.UserContext@ownerId()} AND system_type=#{type} AND TRIM(system_name)=#{name} AND (#{id} IS NULL OR id != #{id})")
    int countSameName(@Param("name") String name, @Param("type") Integer type, @Param("id") Integer id);

    @Select("SELECT id FROM sys_user WHERE id=${@com.security.UserContext@ownerId()} FOR UPDATE")
    int lockOwner();
    // 查询所有业务系统总数
    @Select("SELECT COUNT(*) FROM (SELECT * FROM biz_system WHERE owner_id=${@com.security.UserContext@ownerId()}) biz_system")
    Integer getSystemTotal();

    // 合规状态来自最新测评报告，不再由人工填写的等级决定。
    @Select("SELECT COUNT(*) FROM (SELECT * FROM biz_system WHERE owner_id=${@com.security.UserContext@ownerId()}) b WHERE '合规'=(SELECT r.conclusion FROM (SELECT * FROM eval_task WHERE owner_id=${@com.security.UserContext@ownerId()}) t JOIN (SELECT * FROM eval_report WHERE owner_id=${@com.security.UserContext@ownerId()}) r ON r.task_id=t.id WHERE t.system_id=b.id ORDER BY r.id DESC LIMIT 1)")
    Integer getComplianceSystemCount();

    // 根据系统ID查询系统名称
    @Select("SELECT system_name FROM (SELECT * FROM biz_system WHERE owner_id=${@com.security.UserContext@ownerId()}) biz_system WHERE id = #{systemId}")
    String getSystemNameById(Integer systemId);

    // 查询全部业务系统
    @Select("SELECT * FROM (SELECT * FROM biz_system WHERE owner_id=${@com.security.UserContext@ownerId()}) biz_system ORDER BY id ASC")
    List<BizSystem> selectAllSystem();

    // 根据id查询单条系统
    @Select("SELECT * FROM (SELECT * FROM biz_system WHERE owner_id=${@com.security.UserContext@ownerId()}) biz_system WHERE id = #{id}")
    BizSystem selectSystemById(@Param("id") Integer id);

    @Select("SELECT * FROM (SELECT * FROM biz_system WHERE owner_id=${@com.security.UserContext@ownerId()}) biz_system WHERE system_name=#{name} AND system_type=2 AND access_status=1 ORDER BY id DESC LIMIT 1")
    BizSystem selectLatestCatalogByName(@Param("name") String name);

    // 新增业务系统（包含文件夹路径、名称、文件数）
    @Insert("INSERT INTO biz_system(owner_id,system_name,system_type,access_status,code,folder_name,file_count,code_languages,create_time) " +
            "VALUES(${@com.security.UserContext@ownerId()},#{systemName},#{systemType},#{accessStatus},#{code},#{folderName},#{fileCount},#{codeLanguages},NOW())")
    int insertSystem(BizSystem bizSystem);

    // 编辑业务系统
    @Update("UPDATE biz_system SET system_name=#{systemName},system_type=#{systemType},access_status=#{accessStatus}," +
            "code=#{code},folder_name=#{folderName},file_count=#{fileCount},code_languages=#{codeLanguages} WHERE id=#{id} AND owner_id=${@com.security.UserContext@ownerId()}")
    int updateSystem(BizSystem bizSystem);

    @Select("SELECT * FROM biz_system WHERE id=#{id} AND owner_id=${@com.security.UserContext@ownerId()} FOR UPDATE")
    BizSystem lockSystem(@Param("id") Integer id);

    @Select("SELECT COUNT(*) FROM eval_task WHERE system_id=#{id} AND owner_id=${@com.security.UserContext@ownerId()} AND task_status=1 FOR UPDATE")
    int countRunningTasks(@Param("id") Integer id);

    @Delete("DELETE FROM eval_report WHERE owner_id=${@com.security.UserContext@ownerId()} AND task_id IN (SELECT id FROM eval_task WHERE system_id=#{id} AND owner_id=${@com.security.UserContext@ownerId()})")
    int deleteSystemReports(@Param("id") Integer id);

    @Delete("DELETE FROM risk_alarm WHERE owner_id=${@com.security.UserContext@ownerId()} AND (system_id=#{id} OR task_id IN (SELECT id FROM eval_task WHERE system_id=#{id} AND owner_id=${@com.security.UserContext@ownerId()}))")
    int deleteSystemAlarms(@Param("id") Integer id);

    @Delete("DELETE FROM eval_task WHERE system_id=#{id} AND owner_id=${@com.security.UserContext@ownerId()}")
    int deleteSystemTasks(@Param("id") Integer id);

    // 删除业务系统
    @Delete("DELETE FROM biz_system WHERE id = #{id} AND owner_id=${@com.security.UserContext@ownerId()}")
    int deleteSystem(@Param("id") Integer id);

}
