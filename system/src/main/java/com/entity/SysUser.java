package com.entity;

import lombok.Data;
import java.util.Date;

@Data
public class SysUser {
    private Integer id;
    private String username;
    private String password;
    private String credentialVersion;
    private String realName;
    private Integer roleType;
    private String phone;
    private String email;
    private Integer status;
    private Date createTime;
    private Date lastLogin;
}
