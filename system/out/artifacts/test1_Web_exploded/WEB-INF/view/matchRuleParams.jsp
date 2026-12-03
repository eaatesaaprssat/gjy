<%@ page contentType="text/html;charset=UTF-8" language="java" %>
<%@ taglib prefix="c" uri="http://java.sun.com/jsp/jstl/core" %>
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
</head>
<body>
<div class="top-nav d-flex justify-content-between align-items-center">
    <div class="fs-4 fw-bold"><i class="bi bi-shield-lock-fill me-2"></i>数据安全与密码应用安全自动化测评系统</div>
    <a href="${pageContext.request.contextPath}/standardRule" class="btn btn-light btn-sm">返回规则模块</a>
</div>

<div class="container-fluid px-4 mt-4 mb-5">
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
</div>
</body>
</html>
