package com.service;

import com.util.UploadStorageUtil;
import org.springframework.stereotype.Service;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import javax.sql.DataSource;
import java.nio.file.*;
import java.sql.Statement;

/** Each account receives its own editable demonstration systems once. */
@Service
public class DemoDataService {
    private final JdbcTemplate jdbc;
    private final TransactionTemplate tx;
    @Autowired public DemoDataService(DataSource source) {
        jdbc=new JdbcTemplate(source);
        tx=new TransactionTemplate(new DataSourceTransactionManager(source));
    }
    public void initialize(int userId) {
        tx.executeWithoutResult(status -> {
            Integer initialized=jdbc.queryForObject("SELECT demo_initialized FROM sys_user WHERE id=? FOR UPDATE",Integer.class,userId);
            if (initialized >= 2) return;
            if (initialized == 0) createDemoSystems(userId);
            var systems = jdbc.queryForList(
                    "SELECT id FROM biz_system WHERE owner_id=? AND is_demo=1 ORDER BY id LIMIT 2 FOR UPDATE",
                    Integer.class, userId);
            int index = 0;
            for (int systemId : systems) {
                if (index++ == 0) {
                    addAlarm(userId, systemId, 2, 1, "客户数据加密密钥保存在应用配置中");
                    addAlarm(userId, systemId, 5, 3, "客户资料查询账号的读取权限过宽");
                } else {
                    addAlarm(userId, systemId, 3, 1, "文件传输接口允许明文连接");
                    addAlarm(userId, systemId, 4, 2, "文件服务证书即将到期");
                }
            }
            jdbc.update("UPDATE sys_user SET demo_initialized=2 WHERE id=?",userId);
        });
    }
    private void addAlarm(int userId, int systemId, int type, int level, String description) {
        jdbc.update("INSERT INTO risk_alarm(owner_id,system_id,task_id,risk_type,risk_level,risk_desc,handle_status,create_time) " +
                        "SELECT ?,?,id,?,?,?,0,NOW() FROM eval_task " +
                        "WHERE owner_id=? AND system_id=? AND is_demo=1 ORDER BY id LIMIT 1",
                userId, systemId, type, level, "【演示】" + description, userId, systemId);
    }
    private void createDemoSystems(int userId) {
            for(int i=0;i<2;i++) {
                String name=i==0?"客户管理演示系统":"文件服务演示系统";
                Path folder=UploadStorageUtil.getBaseDir().resolve("users").resolve(Integer.toString(userId)).resolve("demo-"+i);
                try {
                    Files.createDirectories(folder);
                    if(i==0) Files.writeString(folder.resolve("Demo.java"),"class Demo { public static void main(String[] args) { String customerId = \"DEMO-001\"; System.out.println(customerId); } }");
                    else Files.writeString(folder.resolve("demo.py"),"def display(customerId):\n    print(customerId)\n\ndisplay('DEMO-002')\n");
                    Files.writeString(folder.resolve("data-catalog.json"),"[{\"kind\":\"data\",\"name\":\"customerId\"}]");
                } catch(java.io.IOException ex) { throw new IllegalStateException("演示文件初始化失败",ex); }
                var key=new org.springframework.jdbc.support.GeneratedKeyHolder();
                final int index=i;
                jdbc.update(connection -> {
                    var st=connection.prepareStatement("INSERT INTO biz_system(owner_id,system_name,system_type,access_status,code,folder_name,file_count,code_languages,create_time,is_demo) VALUES(?,?,1,1,?,?,1,?,NOW(),1)",Statement.RETURN_GENERATED_KEYS);
                    st.setInt(1,userId);st.setString(2,name);st.setString(3,UploadStorageUtil.toRelativePath(folder));st.setString(4,"demo-"+index);st.setString(5,index==0?"Java":"Python");return st;
                },key);
                jdbc.update("INSERT INTO eval_task(owner_id,system_id,task_name,task_status,create_user,create_time,is_demo) VALUES(?,?,?,0,?,NOW(),1)",userId,key.getKey().intValue(),name+" · 示例测评",userId);
            }
    }
}
