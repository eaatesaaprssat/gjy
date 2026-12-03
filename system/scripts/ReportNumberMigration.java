import java.sql.*;
import java.nio.file.*;
import java.util.*;
import java.util.regex.*;

/** Run once before deploying report numbering. Existing numbers remain stable on subsequent runs. */
class ReportNumberMigration {
 static boolean column(Connection c,String table,String name)throws Exception {
  try(var r=c.getMetaData().getColumns(c.getCatalog(),null,table,name)){return r.next();}
 }
 public static void main(String[] args)throws Exception {
  String xml=Files.readString(Path.of("system/src/main/resources/spring-mvc.xml"));
  var settings=new ArrayList<String>();
  for(String key:List.of("url","username","password")){
   var m=Pattern.compile("<property name=\""+key+"\" value=\"([^\"]*)\"").matcher(xml);
   if(!m.find())throw new IllegalStateException("Missing connection setting");settings.add(m.group(1).replace("&amp;","&"));
  }
  try(var c=DriverManager.getConnection(settings.get(0),settings.get(1),settings.get(2));var s=c.createStatement()){
   try(var r=s.executeQuery("SELECT COUNT(*) FROM eval_task WHERE task_status=1")){r.next();if(r.getInt(1)>0)throw new IllegalStateException("Wait for running evaluations before migration");}
   var backup=Path.of(".analysis-work/backups/report-numbers-"+System.currentTimeMillis()+".csv");Files.createDirectories(backup.getParent());
   try(var out=Files.newBufferedWriter(backup);var r=s.executeQuery("SELECT id,owner_id FROM eval_report ORDER BY id")){
    out.write("report_id,owner_id\n");while(r.next())out.write(r.getLong(1)+","+r.getLong(2)+"\n");
   }
   if(!column(c,"eval_report","report_number"))s.executeUpdate("ALTER TABLE eval_report ADD COLUMN report_number INT NULL");
   if(!column(c,"sys_user","report_sequence"))s.executeUpdate("ALTER TABLE sys_user ADD COLUMN report_sequence INT NOT NULL DEFAULT 0");
   c.setAutoCommit(false);
   try{
    var counters=new HashMap<Long,Integer>();
    try(var r=s.executeQuery("SELECT owner_id,MAX(report_number) FROM eval_report GROUP BY owner_id")){while(r.next())counters.put(r.getLong(1),r.getInt(2));}
    var missing=new ArrayList<long[]>();
    try(var r=s.executeQuery("SELECT id,owner_id FROM eval_report WHERE report_number IS NULL ORDER BY create_time,id")){while(r.next())missing.add(new long[]{r.getLong(1),r.getLong(2)});}
    try(var update=c.prepareStatement("UPDATE eval_report SET report_number=? WHERE id=? AND report_number IS NULL")){
     for(var row:missing){int next=counters.merge(row[1],1,Integer::sum);update.setInt(1,next);update.setLong(2,row[0]);update.executeUpdate();}
    }
    s.executeUpdate("UPDATE sys_user u SET report_sequence=GREATEST(report_sequence,COALESCE((SELECT MAX(r.report_number) FROM eval_report r WHERE r.owner_id=u.id),0))");
    c.commit();
   }catch(Exception e){c.rollback();throw e;}
   boolean indexed;
   try(var r=c.getMetaData().getIndexInfo(c.getCatalog(),null,"eval_report",true,false)){
    indexed=false;while(r.next())if("uq_report_owner_number".equals(r.getString("INDEX_NAME")))indexed=true;
   }
   if(!indexed)s.executeUpdate("ALTER TABLE eval_report ADD UNIQUE INDEX uq_report_owner_number(owner_id,report_number)");
   System.out.println("PASS report numbers backfilled per owner, persistent counters and unique index ready; backup="+backup);
  }
 }
}
