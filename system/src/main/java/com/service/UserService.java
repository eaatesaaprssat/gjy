package com.service;

import com.entity.SysUser;
import com.mapper.SysUserMapper;
import com.security.Passwords;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

@Service
public class UserService {
    @Autowired private SysUserMapper userMapper;

    public SysUser loginCheck(String username, String password) {
        if (username == null || username.isBlank()) return null;
        SysUser user = userMapper.selectUserByUsername(username.trim());
        if (user == null || !Integer.valueOf(1).equals(user.getStatus())
                || !java.util.Set.of(1,4).contains(user.getRoleType())
                || !Passwords.matches(password,user.getPassword())) return null;
        userMapper.recordLogin(user.getId());
        user.setCredentialVersion(Passwords.version(user.getPassword()));
        user.setPassword(null);
        return user;
    }
    public int registerUser(SysUser user) {
        if (user.getUsername()==null || !user.getUsername().matches("[\\p{L}\\p{N}_.@-]{3,50}"))
            throw new IllegalArgumentException("用户名需为 3 至 50 个字母、汉字、数字或常用账号符号");
        Passwords.validateUserStrength(user.getPassword());
        if (user.getRealName()==null || user.getRealName().isBlank() || user.getRealName().length()>30)
            throw new IllegalArgumentException("请填写 1 至 30 字的姓名");
        if (user.getPhone()!=null && user.getPhone().length()>20 || user.getEmail()!=null && user.getEmail().length()>100)
            throw new IllegalArgumentException("联系方式过长");
        user.setUsername(user.getUsername().trim());
        if (userMapper.selectUserByUsername(user.getUsername())!=null) throw new IllegalArgumentException("用户名已存在");
        user.setPassword(Passwords.hash(user.getPassword()));
        user.setRoleType(4);
        try { return userMapper.insertRegisterUser(user); }
        catch (org.springframework.dao.DuplicateKeyException e) { throw new IllegalArgumentException("用户名已存在"); }
    }
}
