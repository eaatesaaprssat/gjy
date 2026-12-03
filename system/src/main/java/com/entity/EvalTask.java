package com.entity;

import lombok.Data;
import java.util.Date;

@Data
public class EvalTask {
    private Integer id;
    private Boolean catalogConnected;
    private String failureMessage;
    private boolean isDemo;
    private Integer systemId;
    private String taskName;
    private Integer taskStatus; // 0待执行 1执行中 2已完成 3失败
    private Integer createUser;
    private Date createTime;
    private Date finishTime;
    // 关联业务系统
    private BizSystem bizSystem = new BizSystem();

    public void setSysType(Integer type) { this.bizSystem.setSystemType(type); }
    // Mybatis 自动注入联表查询字段，对应上面sql别名
    public void setSysId(Integer sysId) {
        this.bizSystem.setId(sysId);
    }
    public void setSystemName(String systemName) {
        this.bizSystem.setSystemName(systemName);
    }
    public void setAccessStatus(Integer accessStatus) {
        this.bizSystem.setAccessStatus(accessStatus);
    }
    public void setCode(String code) {
        this.bizSystem.setCode(code);
    }
    public void setSysCodeLanguages(String codeLanguages) {
        this.bizSystem.setCodeLanguages(codeLanguages);
    }
}
