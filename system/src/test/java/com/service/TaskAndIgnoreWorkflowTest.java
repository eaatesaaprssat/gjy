package com.service;
import com.entity.*;
import com.mapper.*;
import java.lang.reflect.*;
import java.util.*;

public class TaskAndIgnoreWorkflowTest {
    static void check(boolean value) { if (!value) throw new AssertionError(); }
    static void field(Object target,String name,Object value) throws Exception {
        Field field=target.getClass().getDeclaredField(name);field.setAccessible(true);field.set(target,value);
    }
    public static void main(String[] args) throws Exception {
        EvalTask old=new EvalTask();old.setCreateTime(new Date(100));old.setTaskStatus(2);
        old.getBizSystem().setSystemName("测试");
        EvalTask current=new EvalTask();current.setCatalogConnected(true);
        EvalTask snapshot=new EvalTask();snapshot.setCatalogConnected(false);
        BizSystem config=new BizSystem();config.setCreateTime(new Date(200));
        EvalTaskMapper tasks=(EvalTaskMapper)Proxy.newProxyInstance(TaskAndIgnoreWorkflowTest.class.getClassLoader(),
            new Class[]{EvalTaskMapper.class},(p,m,a)->m.getName().equals("selectAllTask")?List.of(old,current,snapshot):null);
        BizSystemMapper systems=(BizSystemMapper)Proxy.newProxyInstance(TaskAndIgnoreWorkflowTest.class.getClassLoader(),
            new Class[]{BizSystemMapper.class},(p,m,a)->m.getName().equals("selectLatestCatalogByName")?config:null);
        EvalTaskService service=new EvalTaskService();
        field(service,"evalTaskMapper",tasks);field(service,"bizSystemMapper",systems);
        field(service,"bizSystemService",new BizSystemService(){public boolean hasCatalog(BizSystem s){return true;}});
        service.getAllTask();
        check(!old.getCatalogConnected() && current.getCatalogConnected() && !snapshot.getCatalogConnected());
        service.destroy();
        RiskAlarmService alarms=new RiskAlarmService();
        List<RiskAlarm> saved=new ArrayList<>();
        RiskAlarmMapper mapper=(RiskAlarmMapper)Proxy.newProxyInstance(TaskAndIgnoreWorkflowTest.class.getClassLoader(),
            new Class[]{RiskAlarmMapper.class},(p,m,a)->{if(m.getName().equals("updateHandle")){saved.add((RiskAlarm)a[0]);return 1;}return null;});
        field(alarms,"riskAlarmMapper",mapper);
        alarms.handleAlarm(1,2,"误报");alarms.batchHandle(List.of(2,3),2,"系统需要");
        check(saved.size()==3);
        try{alarms.handleAlarm(4,2,"");throw new AssertionError();}catch(IllegalArgumentException expected){}
        alarms.handleAlarm(5,1,"已修复");
        check(saved.size()==4);
        System.out.println("PASS task snapshots, historical timing, individual/batch ignore reasons");
    }
}
