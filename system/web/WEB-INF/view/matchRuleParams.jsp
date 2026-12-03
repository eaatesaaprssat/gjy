<%@ page contentType="text/html;charset=UTF-8" language="java" %>
<%@ taglib prefix="c" uri="http://java.sun.com/jsp/jstl/core" %>
<%@ taglib prefix="fmt" uri="http://java.sun.com/jsp/jstl/fmt" %>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>参数说明 - 测评规则</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.10.0/font/bootstrap-icons.css">
    <style>
        :root {
            --primary-dark: #0F4C9E;
            --primary-main: #165DFF;
            --primary-bg: #F0F7FF;
            --border-blue: #C6E0FF;
        }
        body { background-color: var(--primary-bg); font-family: "Microsoft YaHei", sans-serif; }
        .top-nav {
            background: linear-gradient(90deg, var(--primary-dark), var(--primary-main));
            color: #fff; padding: 14px 30px;
        }
        .content-card {
            background: #fff; border-radius: 16px; border: 1px solid var(--border-blue);
            box-shadow: 0 8px 24px rgba(22, 93, 255, 0.08);
        }
        .table thead tr { background-color: var(--primary-bg); }
        .table th { color: var(--primary-dark); white-space: nowrap; }
        .cat { font-weight: 600; color: var(--primary-dark); }
    </style>
<link rel="stylesheet" href="${pageContext.request.contextPath}/assets/app-layout.css">
</head>
<body>
<c:set var="activeNav" value="standardRule"/>
<%@ include file="shared/header.jspf" %>

<div class="app-shell"><div class="app-layout">
<%@ include file="shared/sidebar.jspf" %>
<div class="app-main report-content">
    <div class="content-card p-4 mb-4">
        <h3 class="fw-bold mb-2">匹配规则参数说明</h3>
        <p class="text-secondary mb-0">
            解释四部分匹配规则中的枚举、数值单位、比较方式和代码判定结果。
            集合值使用 <code>|</code> 分隔；<code>0</code> 在布尔字段表示不要求，在阈值字段表示没有统一固定值。
        </p>
    </div>
    <div class="content-card p-3">
        <div class="table-responsive">
            <table class="table table-hover align-middle">
                <thead>
                <tr>
                    <th>类别</th>
                    <th>参数或枚举值</th>
                    <th>含义</th>
                    <th>建议匹配方法</th>
                    <th>代码判定示例</th>
                </tr>
                </thead>
                <tbody>
                <c:forEach items="${paramList}" var="item">
                    <tr>
                        <td class="cat">${item.category}</td>
                        <td><code>${item.paramName}</code></td>
                        <td>${item.meaning}</td>
                        <td><span class="badge text-bg-light">${item.matchMethod}</span></td>
                        <td>${item.example}</td>
                    </tr>
                </c:forEach>
                </tbody>
            </table>
        </div>
    </div>
</div></div></div>
</body>
</html>
