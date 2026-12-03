import java.sql.*;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.regex.*;
import com.security.Passwords;

/** Run after compiling the account-aware application. Writes a complete SQL backup first. */
class AccountSchemaMigration {
 static Connection connect()throws Exception{
  String xml=Files.readString(Path.of("system/src/main/resources/spring-mvc.xml"));
  String[] values=new String[3];int i=0;
  for(String name:new String[]{"url","username","password"}){
   var m=Pattern.compile("<property name=\""+name+"\" value=\"([^\"]*)\"").matcher(xml);
   if(!m.find())throw new IllegalStateException("Database setting missing");
   values[i++]=m.group(1).replace("&amp;","&");
  }
  return DriverManager.getConnection(values[0],values[1],values[2]);
 }

 static boolean column(Connection c,String table,String column)throws Exception {
  try(var r=c.getMetaData().getColumns(c.getCatalog(),null,table,column)){return r.next();}
 }
 static String value(Object o) {
  if(o==null)return "NULL";
  if(o instanceof Boolean b)return b?"1":"0";
  if(o instanceof Number)return o.toString();
  byte[] bytes=o instanceof byte[]?(byte[])o:o.toString().getBytes(StandardCharsets.UTF_8);
  return "CONVERT(X'"+HexFormat.of().formatHex(bytes)+"' USING utf8mb4)";
 }
 public static void main(String[] args)throws Exception{
  try(var c=connect();var st=c.createStatement()){
   Path backup=Path.of(".analysis-work","backups","accounts-"+System.currentTimeMillis()+".sql");
   Files.createDirectories(backup.getParent());
   try(var out=Files.newBufferedWriter(backup)){
    out.write("SET FOREIGN_KEY_CHECKS=0;\n");
    List<String> tables=new ArrayList<>();
    try(var r=st.executeQuery("SHOW FULL TABLES WHERE Table_type='BASE TABLE'")){while(r.next())tables.add(r.getString(1));}
    for(String table:tables){
     try(var r=st.executeQuery("SHOW CREATE TABLE `"+table+"`")){r.next();out.write("DROP TABLE IF EXISTS `"+table+"`;\n"+r.getString(2)+";\n");}
     try(var r=st.executeQuery("SELECT * FROM `"+table+"`")){
      int cols=r.getMetaData().getColumnCount();
      while(r.next()){
       List<String> values=new ArrayList<>();
       for(int i=1;i<=cols;i++)values.add(value(r.getObject(i)));
       out.write("INSERT INTO `"+table+"` VALUES("+String.join(",",values)+");\n");
      }
     }
    }
    out.write("SET FOREIGN_KEY_CHECKS=1;\n");
   }
   System.out.println("Database backup: "+backup.toAbsolutePath());
   st.executeUpdate("UPDATE sys_user SET role_type=4 WHERE role_type IN (2,3)");
   int admin;
   try(var r=st.executeQuery("SELECT id FROM sys_user WHERE role_type=1 ORDER BY id LIMIT 1")){if(!r.next())throw new IllegalStateException("Administrator required");admin=r.getInt(1);}
   if(!column(c,"sys_user","demo_initialized"))st.execute("ALTER TABLE sys_user ADD COLUMN demo_initialized TINYINT NOT NULL DEFAULT 0");
   for(String table:List.of("biz_system","eval_task","risk_alarm","eval_report","compliance_check_run","compliance_check_finding")){
    if(!column(c,table,"owner_id"))st.execute("ALTER TABLE "+table+" ADD COLUMN owner_id BIGINT NULL, ADD INDEX idx_"+table+"_owner(owner_id)");
   }
   for(String table:List.of("biz_system","eval_task"))if(!column(c,table,"is_demo"))st.execute("ALTER TABLE "+table+" ADD COLUMN is_demo TINYINT NOT NULL DEFAULT 0");
   st.executeUpdate("UPDATE eval_task t JOIN sys_user u ON t.create_user=u.id SET t.owner_id=u.id WHERE t.owner_id IS NULL");
   st.executeUpdate("UPDATE biz_system b JOIN (SELECT system_id,MIN(owner_id) AS owner,COUNT(DISTINCT owner_id) AS owners FROM eval_task GROUP BY system_id) t ON t.system_id=b.id SET b.owner_id=t.owner WHERE b.owner_id IS NULL AND t.owners=1");
   st.executeUpdate("UPDATE biz_system b JOIN (SELECT system_name,MIN(owner_id) AS owner,COUNT(DISTINCT owner_id) AS owners FROM (SELECT * FROM biz_system) owned WHERE system_type=1 AND owner_id IS NOT NULL GROUP BY system_name) s ON b.system_name=s.system_name SET b.owner_id=s.owner WHERE b.owner_id IS NULL AND b.system_type=2 AND s.owners=1");
   st.executeUpdate("UPDATE biz_system SET owner_id="+admin+" WHERE owner_id IS NULL");
   st.executeUpdate("UPDATE risk_alarm r JOIN biz_system b ON b.id=r.system_id SET r.owner_id=b.owner_id WHERE r.owner_id IS NULL");
   st.executeUpdate("UPDATE eval_report r JOIN eval_task t ON t.id=r.task_id SET r.owner_id=t.owner_id WHERE r.owner_id IS NULL");
   st.executeUpdate("UPDATE compliance_check_finding f JOIN compliance_check_run r ON r.id=f.run_id SET f.owner_id=COALESCE(r.owner_id,"+admin+") WHERE f.owner_id IS NULL");
   for(String table:List.of("biz_system","eval_task","risk_alarm","eval_report","compliance_check_run","compliance_check_finding")){
    st.executeUpdate("UPDATE "+table+" SET owner_id="+admin+" WHERE owner_id IS NULL");
    st.execute("ALTER TABLE "+table+" MODIFY COLUMN owner_id BIGINT NOT NULL");
   }
   try(var r=st.executeQuery("SELECT id,password FROM sys_user")){
    List<Map.Entry<Integer,String>> updates=new ArrayList<>();
    while(r.next())if(!r.getString(2).startsWith("pbkdf2$"))updates.add(Map.entry(r.getInt(1),Passwords.hash(r.getString(2))));
    try(var u=c.prepareStatement("UPDATE sys_user SET password=? WHERE id=?")){
     for(var row:updates){u.setString(1,row.getValue());u.setInt(2,row.getKey());u.executeUpdate();}
    }
   }
   st.execute("DROP TABLE IF EXISTS eval_rule");
   st.execute("DROP TABLE IF EXISTS eval_standard");
   System.out.println("Account ownership, two roles and password hashes migrated; retired legacy rule tables removed");
  }
 }
}
