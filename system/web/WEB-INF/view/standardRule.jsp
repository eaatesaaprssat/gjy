<%@ page contentType="text/html;charset=UTF-8" language="java" %>
<%@ taglib prefix="c" uri="http://java.sun.com/jsp/jstl/core" %>
<%@ taglib prefix="fmt" uri="http://java.sun.com/jsp/jstl/fmt" %>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>测评规则库 - 数据安全与密码应用安全自动化测评系统</title>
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
        body { background-color: var(--primary-bg); font-family: "Microsoft YaHei", sans-serif; }
        .top-nav {
            background: linear-gradient(90deg, var(--primary-dark), var(--primary-main));
            color: #fff; padding: 14px 30px;
            box-shadow: 0 2px 10px rgba(22, 93, 255, 0.2);
        }
        .logout-btn { color:#fff; text-decoration:none; padding:4px 12px; border:1px solid #fff; border-radius:6px; }
        .logout-btn:hover { background:#fff; color:var(--primary-main); }
        .sidebar-menu {
            background: #fff; border-radius: 12px; border: 1px solid var(--border-blue); padding: 20px 0;
        }
        .menu-item {
            display:block; padding: 12px 24px; color: var(--text-gray);
            cursor: pointer; transition: 0.2s; text-decoration: none;
        }
        .menu-item.active {
            background-color: var(--primary-bg); color: var(--primary-main);
            border-left: 4px solid var(--primary-main);
        }
        .menu-item:hover { background-color: var(--primary-bg); color: var(--primary-main); }
        .hero {
            background: linear-gradient(135deg, #0F4C9E 0%, #165DFF 55%, #7CB3FF 100%);
            color: #fff; border-radius: 16px; padding: 28px 32px;
            box-shadow: 0 10px 28px rgba(15, 76, 158, 0.22);
        }
        .module-card {
            display: block; text-decoration: none; color: inherit;
            background: #fff; border-radius: 18px; overflow: hidden;
            border: 1px solid var(--border-blue);
            box-shadow: 0 8px 24px rgba(22, 93, 255, 0.08);
            transition: transform 0.25s ease, box-shadow 0.25s ease;
            min-height: 280px;
        }
        .module-card:hover {
            transform: translateY(-8px);
            box-shadow: 0 16px 36px rgba(22, 93, 255, 0.18);
            color: inherit;
        }
        .module-band { height: 8px; }
        .band-gm { background: linear-gradient(90deg, #B42318, #F04438); }
        .band-ca { background: linear-gradient(90deg, #165DFF, #36BFFA); }
        .band-km { background: linear-gradient(90deg, #6941C6, #9B8AFB); }
        .band-rv { background: linear-gradient(90deg, #027A48, #32D583); }
        .icon-wrap {
            width: 56px; height: 56px; border-radius: 16px;
            display: flex; align-items: center; justify-content: center;
            font-size: 26px; color: #fff;
        }
        .icon-gm { background: linear-gradient(135deg, #B42318, #F04438); }
        .icon-ca { background: linear-gradient(135deg, #165DFF, #36BFFA); }
        .icon-km { background: linear-gradient(135deg, #6941C6, #9B8AFB); }
        .icon-rv { background: linear-gradient(135deg, #027A48, #32D583); }
        .count-pill {
            background: #F0F7FF; color: var(--primary-dark);
            border-radius: 999px; padding: 4px 12px; font-size: 13px; font-weight: 600;
        }
        .enter-link { color: var(--primary-main); font-weight: 600; }
    </style>
<link rel="stylesheet" href="${pageContext.request.contextPath}/assets/app-layout.css">
</head>
<body>
<c:set var="activeNav" value="standardRule"/>
<%@ include file="shared/header.jspf" %>

<div class="app-shell">
    <div class="app-layout">
        <%@ include file="shared/sidebar.jspf" %>

        <div class="app-main">
            <div class="hero mb-4">
                <div class="d-flex justify-content-between align-items-start flex-wrap gap-3">
                    <div>
                        <div class="text-white-50 small mb-2">MATCH RULE LIBRARY</div>
                        <h3 class="fw-bold mb-2">四种测评规则模块</h3>
                        <p class="mb-0" style="max-width: 720px; opacity: .92;">
                            国密应用、常见算法模式、密钥管理、随机值与初始值。
                            点击任一模块查看全部字段；源码测评通过各语言的密码 API 规则和安全流分析检查误用。
                        </p>
                    </div>
                    <a href="${pageContext.request.contextPath}/standardRule/params" class="btn btn-light">
                        <i class="bi bi-journal-code me-1"></i>参数说明
                    </a>
                </div>
            </div>

            <div class="row g-4">
                <c:forEach items="${moduleList}" var="module">
                    <div class="col-md-6">
                        <a class="module-card" href="${pageContext.request.contextPath}/standardRule/module?code=${module.moduleCode}">
                            <c:choose>
                                <c:when test="${module.moduleCode == 'GM'}"><div class="module-band band-gm"></div></c:when>
                                <c:when test="${module.moduleCode == 'CA'}"><div class="module-band band-ca"></div></c:when>
                                <c:when test="${module.moduleCode == 'KM'}"><div class="module-band band-km"></div></c:when>
                                <c:otherwise><div class="module-band band-rv"></div></c:otherwise>
                            </c:choose>
                            <div class="p-4">
                                <div class="d-flex justify-content-between align-items-center mb-3">
                                    <c:choose>
                                        <c:when test="${module.moduleCode == 'GM'}"><div class="icon-wrap icon-gm"><i class="bi bi-flag"></i></div></c:when>
                                        <c:when test="${module.moduleCode == 'CA'}"><div class="icon-wrap icon-ca"><i class="bi bi-cpu"></i></div></c:when>
                                        <c:when test="${module.moduleCode == 'KM'}"><div class="icon-wrap icon-km"><i class="bi bi-key"></i></div></c:when>
                                        <c:otherwise><div class="icon-wrap icon-rv"><i class="bi bi-shuffle"></i></div></c:otherwise>
                                    </c:choose>
                                    <span class="count-pill">${module.ruleCount} 条规则</span>
                                </div>
                                <div class="text-secondary small mb-1">${module.moduleCode} · 第 ${module.sortNo} 部分</div>
                                <h4 class="fw-bold mb-2">${module.moduleName}</h4>
                                <p class="text-secondary mb-4">${module.description}</p>
                                <div class="enter-link">
                                    进入查看完整规则 <i class="bi bi-arrow-right"></i>
                                </div>
                            </div>
                        </a>
                    </div>
                </c:forEach>
                <c:if test="${empty moduleList}">
                    <div class="col-12">
                        <div class="bg-white rounded-4 p-5 text-center text-secondary border">
                            尚未导入匹配规则。请先执行
                            <code>src/main/resources/sql/init_match_rule.sql</code>
                        </div>
                    </div>
                </c:if>
            </div>
        </div>
    </div>
</div>
</body>
</html>
