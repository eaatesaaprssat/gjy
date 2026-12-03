package com.service;

import com.entity.SysUser;
import com.security.UserContext;
import com.security.Passwords;
import org.apache.ibatis.session.Configuration;
import java.util.*;

/** Run with the application classpath; checks dynamic ownership and password verification without a database. */
public class AccountIsolationTest {
    private static void check(boolean value, String message) {
        if (!value) throw new AssertionError(message);
    }
    public static void main(String[] args) throws Exception {
        String password="Account-regression-2026!";
        String first=Passwords.hash(password), second=Passwords.hash(password);
        check(!first.equals(second),"Each password gets its own salt");
        check(Passwords.matches(password,first),"Correct password accepted");
        check(!Passwords.matches("wrong",first),"Wrong password rejected");
        check(!Passwords.matches(password,password),"Plaintext cannot authenticate");
        var configuration=new Configuration();
        for(String mapper:List.of("BizSystem","EvalTask","RiskAlarm","EvalReport","Dashboard","PrivacyCompliance")) {
            configuration.addMapper(Class.forName("com.mapper."+mapper+"Mapper"));
        }
        Map<String,Object> parameters=new HashMap<>();
        for(String field:List.of("id","systemId","taskId","handleStatus","riskLevel","runId")) parameters.put(field,1);
        parameters.put("list",List.of(Map.of("id",1)));
        parameters.put("idList",List.of(1,2));
        int checked=0;
        try {
            for(String name:configuration.getMappedStatementNames()) {
                if(!name.contains(".") || name.endsWith(".selectEnabledRules")) continue;
                var statement=configuration.getMappedStatement(name);
                for(int owner:List.of(7,19)) {
                    var user=new SysUser();
                    user.setId(owner);
                    user.setRoleType(4);
                    UserContext.set(user);
                    String sql=statement.getBoundSql(parameters).getSql();
                    check(sql.contains("owner_id="+owner) || (sql.contains("owner_id,") && sql.matches("(?s).*VALUES\\s*\\(\\s*"+owner+",.*")),"Statement must follow current owner: "+name);
                }
                UserContext.clear();
                boolean denied=false;
                try { statement.getBoundSql(parameters); }
                catch(RuntimeException expected) { denied=true; }
                check(denied,"Missing account must fail closed: "+name);
                checked++;
            }
        } finally { UserContext.clear(); }
        System.out.println("PASS password salts and "+checked+" account-scoped SQL operations across users and anonymous requests");
    }
}
