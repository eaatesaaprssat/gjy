<%@ page contentType="text/html;charset=UTF-8" language="java" %>
<%@ taglib prefix="c" uri="http://java.sun.com/jsp/jstl/core" %>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>账号注册 - 数据安全与密码应用安全自动化测评系统</title>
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
            margin:0;
        }
        .reg-wrap {
            width:460px;
            background:#fff;
            border-radius:14px;
            border:1px solid var(--border-blue);
            box-shadow:0 6px 24px rgba(22,93,255,0.14);
            overflow:hidden;
        }
        .reg-header {
            background: linear-gradient(90deg, var(--primary-dark), var(--primary-main));
            color:#fff;
            padding:18px;
            text-align:center;
        }
        .reg-body {
            padding:30px;
        }
        .form-label {
            color:var(--primary-dark);
            font-weight:500;
        }
        .form-control {
            border:1px solid var(--border-blue);
        }
        .form-control:focus {
            border-color:var(--primary-main);
            box-shadow:0 0 0 3px rgba(22,93,255,0.2);
        }
        .reg-btn {
            width:100%;
            background: linear-gradient(90deg, var(--primary-dark), var(--primary-main));
            border:none;
            padding:10px;
        }
        .tip-success {
            color:#039855;
            text-align:center;
            margin-bottom:16px;
        }
        .tip-error {
            color:#D92D20;
            text-align:center;
            margin-bottom:16px;
        }
        .login-back {
            text-align:center;
            margin-top:16px;
        }
        .login-back a {
            color:var(--primary-main);
            text-decoration:none;
        }
    </style>
    <link rel="stylesheet" href="${pageContext.request.contextPath}/assets/auth.css?v=<%= application.getResource("/assets/auth.css").openConnection().getLastModified() %>">
</head>
<body>
<main class="auth-shell">
<aside class="auth-brand" aria-label="平台介绍"><div class="auth-mark"><i class="bi bi-shield-lock"></i> SECURITY ASSESSMENT</div><div><h1>让安全有据可依<br>让风险清晰可见</h1><p>数据安全与密码应用安全自动化测评系统<br>连接代码分析、密码检测与测评报告，构建清晰可信的安全工作空间。</p><div class="auth-tags"><span>多语言代码分析</span><span>密码应用测评</span><span>风险证据追踪</span></div></div><small>DATA SECURITY · CRYPTOGRAPHY<br>统一测评工作台</small></aside>
<section class="auth-panel">
<div class="reg-wrap">
    <div class="reg-header">
        <h5 class="mb-0"><i class="bi bi-person-plus-fill me-2"></i>创建您的账号</h5>
        <p class="auth-description">填写基本信息，开始使用安全测评工作台。</p>
    </div>
    <div class="reg-body">
        <c:if test="${regMsg != null}">
            <div class="${regMsg.contains('成功') ? 'tip-success' : 'tip-error'}"><c:out value="${regMsg}"/></div>
        </c:if>
        <form action="${pageContext.request.contextPath}/register" method="post">
            <div class="mb-3">
                <label class="form-label">登录用户名</label>
                <input type="text" name="username" class="form-control" placeholder="自定义登录账号" autocomplete="username" required>
            </div>
            <div class="mb-3">
                <label class="form-label">登录密码</label>
                <input type="password" name="password" class="form-control" placeholder="密码长度须大于 8 位" minlength="9" maxlength="128" autocomplete="new-password" data-password-policy="business" required>
                <small class="text-secondary">密码长度须大于 8 位，最多 128 位。</small>
            </div>
            <div class="mb-3">
                <label class="form-label">真实姓名</label>
                <input type="text" name="realName" class="form-control" placeholder="输入您的姓名" required>
            </div>
            <div class="mb-3">
                <label class="form-label">联系电话</label>
                <input type="text" name="phone" class="form-control" placeholder="手机号" required>
            </div>
            <div class="mb-4">
                <label class="form-label">邮箱地址</label>
                <input type="email" name="email" class="form-control" placeholder="邮箱">
            </div>
            <button class="btn reg-btn text-white">完成注册</button>
        </form>
        <div class="login-back">
            已有账号？<a href="${pageContext.request.contextPath}/login">返回登录</a>
        </div>
    </div>
</div>
</section></main>
<script src="${pageContext.request.contextPath}/assets/auth.js?v=<%= application.getResource("/assets/auth.js").openConnection().getLastModified() %>"></script>
</body>
</html>
