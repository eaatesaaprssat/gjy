package com.entity;

import lombok.Data;
import java.util.Date;

@Data
public class BizSystem {
    private Integer id;
    private boolean isDemo;
    private String systemName;
    private Integer systemType;
    private Integer accessStatus;
    private boolean catalogConnected;
    private Integer complianceLevel;
    private Date createTime;
    // 存储源码文件夹相对路径（相对于 upload/code 根目录）
    private String code;
    // 新增：原始文件夹名称
    private String folderName;
    // 新增：文件总数
    private Integer fileCount;
    // 检测语言：Java,C/C++,Python,配置（上传时自动识别）
    private String codeLanguages;

    // === 新增getter/setter ===
    public String getFolderName() {
        return folderName;
    }
    public void setFolderName(String folderName) {
        this.folderName = folderName;
    }
    public Integer getFileCount() {
        return fileCount;
    }
    public void setFileCount(Integer fileCount) {
        this.fileCount = fileCount;
    }
    public String getCodeLanguages() {
        return codeLanguages;
    }
    public void setCodeLanguages(String codeLanguages) {
        this.codeLanguages = codeLanguages;
    }

}