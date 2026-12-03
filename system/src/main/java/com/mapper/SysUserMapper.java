package com.mapper;
import com.entity.SysUser;
import org.apache.ibatis.annotations.*;
public interface SysUserMapper {
    @Update("UPDATE sys_user SET real_name=#{name},phone=#{phone},email=#{email} WHERE id=#{id} AND status=1")
    int updateProfile(@Param("id") int id,@Param("name") String name,@Param("phone") String phone,@Param("email") String email);
    @Update("UPDATE sys_user SET password=#{password} WHERE id=#{id} AND password=#{oldHash} AND status=1")
    int updatePassword(@Param("id") int id,@Param("oldHash") String oldHash,@Param("password") String password);
    @Select("SELECT * FROM sys_user WHERE username=#{username}")
    SysUser selectUserByUsername(@Param("username") String username);
    @Select("SELECT * FROM sys_user WHERE id=#{id}")
    SysUser selectAccountById(@Param("id") Integer id);
    @Insert("INSERT INTO sys_user(username,password,real_name,role_type,phone,email,status,create_time) VALUES(#{username},#{password},#{realName},4,#{phone},#{email},1,NOW())")
    @Options(useGeneratedKeys=true,keyProperty="id")
    int insertRegisterUser(SysUser user);
    @Update("UPDATE sys_user SET last_login=NOW() WHERE id=#{id}")
    int recordLogin(@Param("id") int id);
}
