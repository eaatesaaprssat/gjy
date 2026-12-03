package com.util;

import org.apache.ibatis.io.Resources;
import org.apache.ibatis.session.SqlSession;
import org.apache.ibatis.session.SqlSessionFactory;
import org.apache.ibatis.session.SqlSessionFactoryBuilder;

import java.io.IOException;
import java.io.InputStream;

// MyBatis工具类：单例模式创建SqlSessionFactory，获取SqlSession
public class MyBatisUtil {
    // 静态变量保存SqlSessionFactory（全局唯一）
    private static SqlSessionFactory sqlSessionFactory;

    // 静态代码块初始化SqlSessionFactory
    static {
        try {
            // 读取MyBatis核心配置文件
            String resource = "mybatis-config.xml";
            InputStream inputStream = Resources.getResourceAsStream(resource);
            sqlSessionFactory = new SqlSessionFactoryBuilder().build(inputStream);
        } catch (IOException e) {
            e.printStackTrace();
            throw new RuntimeException("MyBatis初始化失败！", e);
        }
    }

    // 获取SqlSession（自动提交事务，简化开发）
    public static SqlSession getSqlSession() {
        // true = 自动提交事务，false = 手动提交（默认）
        return sqlSessionFactory.openSession(true);
    }

    // 关闭SqlSession（可选，try-with-resources会自动关闭）
    public static void closeSqlSession(SqlSession sqlSession) {
        if (sqlSession != null) {
            sqlSession.close();
        }
    }
}