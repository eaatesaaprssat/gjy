<%@ page contentType="text/html;charset=UTF-8" language="java" %>
<%@ taglib prefix="c" uri="http://java.sun.com/jsp/jstl/core" %>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>系统登录 - 数据安全与密码应用安全自动化测评系统</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.10.0/font/bootstrap-icons.css">
    <style>
        :root {
            --primary-dark: #0F4C9E;
            --primary-main: #165DFF;
            --primary-light: #4080FF;
            --primary-bg: #F0F7FF;
            --text-dark: #1D2939;
            --text-gray: #667085;
            --border-blue: #C6E0FF;
        }
        body {
            background-color: var(--primary-bg);
            font-family: "Microsoft YaHei", sans-serif;
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
            margin: 0;
        }
        .login-wrap {
            width: 440px;
            background: #fff;
            border-radius: 14px;
            border: 1px solid var(--border-blue);
            box-shadow: 0 6px 24px rgba(22, 93, 255, 0.14);
            overflow: hidden;
        }
        .login-header {
            background: linear-gradient(90deg, var(--primary-dark), var(--primary-main));
            color: white;
            padding: 18px;
            text-align: center;
        }
        .login-body {
            padding: 32px;
        }
        .form-label {
            color: var(--primary-dark);
            font-weight: 500;
        }
        .form-control,.form-select {
            border: 1px solid var(--border-blue);
        }
        .form-control:focus,.form-select:focus {
            border-color: var(--primary-main);
            box-shadow: 0 0 0 3px rgba(22,93,255,0.2);
        }
        .login-btn {
            width: 100%;
            background: linear-gradient(90deg, var(--primary-dark), var(--primary-main));
            border: none;
            padding: 10px;
            font-size: 16px;
        }
        .login-btn:hover {
            opacity: 0.92;
        }
        .err-tip {
            color: #D92D20;
            text-align: center;
            margin-bottom:16px;
        }
        .reg-link {
            text-align: center;
            margin-top:16px;
        }
        .reg-link a {
            color: var(--primary-main);
            text-decoration: none;
        }
    </style>
    <link rel="stylesheet" href="${pageContext.request.contextPath}/assets/auth.css?v=<%= application.getResource("/assets/auth.css").openConnection().getLastModified() %>">
</head>
<body>
<main class="auth-shell">
<aside class="auth-brand" aria-label="平台介绍"><div class="auth-mark"><i class="bi bi-shield-lock"></i> SECURITY ASSESSMENT</div><div><h1>让安全有据可依<br>让风险清晰可见</h1><p>数据安全与密码应用安全自动化测评系统<br>连接代码分析、密码检测与测评报告，构建清晰可信的安全工作空间。</p><div class="auth-tags"><span>多语言代码分析</span><span>密码应用测评</span><span>风险证据追踪</span></div></div><small>DATA SECURITY · CRYPTOGRAPHY<br>统一测评工作台</small></aside>
<section class="auth-panel">
<div class="login-wrap">
    <div class="login-header">
        <h5 class="mb-0"><i class="bi bi-shield-lock-fill me-2"></i>欢迎回来</h5>
        <p class="auth-description">登录您的账号，进入安全测评工作台。</p>
    </div>
    <div class="login-body">
        <c:if test="${not empty registrationNotice}">
            <p role="status" style="color:#176443"><c:out value="${registrationNotice}"/></p>
        </c:if>
        <c:if test="${errorMsg != null}">
            <div class="err-tip"><c:out value="${errorMsg}"/></div>
        </c:if>
        <form action="${pageContext.request.contextPath}/login" method="post">
            <div class="mb-4">
                <label class="form-label" for="loginUsername">用户名</label>
                <input id="loginUsername" type="text" name="username" class="form-control" placeholder="请输入您的账号" autocomplete="username" maxlength="50" required>
            </div>
            <div class="mb-4">
                <label class="form-label">登录密码</label>
                <input type="password" name="password" class="form-control" placeholder="请输入登录密码" autocomplete="current-password" required>
            </div>
            <button class="btn login-btn text-white">登录系统</button>
        </form>
        <div class="reg-link">
            暂无账号？<a href="${pageContext.request.contextPath}/register">前往注册</a>
        </div>
    </div>
</div>
</section></main>
<script src="${pageContext.request.contextPath}/assets/auth.js?v=<%= application.getResource("/assets/auth.js").openConnection().getLastModified() %>"></script>
</body>
</html>
