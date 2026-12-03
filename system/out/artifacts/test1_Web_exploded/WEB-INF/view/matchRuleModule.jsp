<%@ page contentType="text/html;charset=UTF-8" language="java" %>
<%@ taglib prefix="c" uri="http://java.sun.com/jsp/jstl/core" %>
<%@ taglib prefix="fmt" uri="http://java.sun.com/jsp/jstl/fmt" %>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>${module.moduleName} - 测评规则</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.10.0/font/bootstrap-icons.css">
    <style>
        :root {
            --primary-dark: #0F4C9E;
            --primary-main: #165DFF;
            --primary-bg: #F0F7FF;
            --text-dark: #1D2939;
            --text-gray: #667085;
            --border-blue: #C6E0FF;
        }
        body { background-color: var(--primary-bg); font-family: "Microsoft YaHei", sans-serif; }
        .top-nav {
            background: linear-gradient(90deg, var(--primary-dark), var(--primary-main));
            color: #fff; padding: 14px 30px;
        }
        .logout-btn { color:#fff; text-decoration:none; padding:4px 12px; border:1px solid #fff; border-radius:6px; }
        .content-card {
            background: #fff; border-radius: 16px; border: 1px solid var(--border-blue);
            box-shadow: 0 8px 24px rgba(22, 93, 255, 0.08);
        }
        .table thead tr { background-color: var(--primary-bg); }
        .table th { color: var(--primary-dark); white-space: nowrap; font-size: 13px; }
        .table td { font-size: 13px; vertical-align: middle; }
        .regex-cell { max-width: 220px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-family: Consolas, monospace; font-size: 12px; }
        .badge-allow { background: #039855; }
        .badge-cond { background: #DC6803; }
        .badge-deny { background: #D92D20; }
        .filter-chip { border: 1px solid var(--border-blue); border-radius: 999px; padding: 4px 12px; background: #fff; cursor: pointer; }
        .filter-chip.active { background: var(--primary-main); color: #fff; border-color: var(--primary-main); }
    </style>
</head>
<body>
<div class="top-nav d-flex justify-content-between align-items-center">
    <div class="fs-4 fw-bold"><i class="bi bi-shield-lock-fill me-2"></i>数据安全与密码应用安全自动化测评系统</div>
    <div class="d-flex align-items-center gap-4">
        <span>当前登录：${loginUser.realName}</span>
        <a href="${pageContext.request.contextPath}/logout" class="logout-btn">退出登录</a>
    </div>
</div>

<div class="container-fluid px-4 mt-4 mb-5">
    <div class="d-flex justify-content-between align-items-center mb-3">
        <div>
            <a href="${pageContext.request.contextPath}/standardRule" class="text-decoration-none">标准规则库</a>
            <span class="text-secondary mx-2">/</span>
            <strong>${module.moduleName}</strong>
        </div>
        <div class="d-flex gap-2">
            <a href="${pageContext.request.contextPath}/standardRule/params" class="btn btn-outline-primary btn-sm">参数说明</a>
            <a href="${pageContext.request.contextPath}/standardRule" class="btn btn-outline-secondary btn-sm">返回模块</a>
        </div>
    </div>

    <div class="content-card p-4 mb-4">
        <div class="d-flex justify-content-between align-items-start flex-wrap gap-3">
            <div>
                <div class="text-secondary small">${module.moduleCode} · 第 ${module.sortNo} 部分</div>
                <h3 class="fw-bold mb-2">${module.moduleName}</h3>
                <p class="text-secondary mb-0">${module.description}</p>
            </div>
            <div class="text-end">
                <div class="fs-2 fw-bold" style="color: var(--primary-main);">${module.ruleCount}</div>
                <div class="text-secondary">条完整规则</div>
            </div>
        </div>
        <div class="d-flex flex-wrap gap-2 mt-3" id="statusFilter">
            <span class="filter-chip active" data-status="ALL">全部</span>
            <span class="filter-chip" data-status="DENY">DENY</span>
            <span class="filter-chip" data-status="CONDITIONAL">CONDITIONAL</span>
            <span class="filter-chip" data-status="ALLOW">ALLOW</span>
        </div>
    </div>

    <div class="content-card p-3">
        <div class="table-responsive">
            <table class="table table-hover align-middle" id="ruleTable">
                <thead>
                <tr>
                    <th>规则编号</th>
                    <th>匹配键</th>
                    <th>算法标识</th>
                    <c:if test="${module.moduleCode == 'GM' || module.moduleCode == 'CA'}">
                        <th>用途</th>
                    </c:if>
                    <th>允许状态</th>
                    <c:if test="${module.moduleCode == 'GM' || module.moduleCode == 'CA'}">
                        <th>代码名称正则</th>
                        <th>API正则</th>
                        <th>密钥长度</th>
                        <th>工作模式</th>
                    </c:if>
                    <c:if test="${module.moduleCode == 'KM'}">
                        <th>密钥类型</th>
                        <th>密钥长度</th>
                        <th>最小值</th>
                        <th>生成源</th>
                        <th>存储介质</th>
                    </c:if>
                    <c:if test="${module.moduleCode == 'RV'}">
                        <th>工作模式</th>
                        <th>随机源</th>
                        <th>IV长度</th>
                        <th>IV必须存在</th>
                        <th>禁止固定值</th>
                    </c:if>
                    <th>标准编号</th>
                    <th>优先级</th>
                </tr>
                </thead>
                <tbody>
                <c:forEach items="${ruleList}" var="rule">
                    <tr data-status="${rule.allowStatus}">
                        <td><code>${rule.ruleCode}</code></td>
                        <td>${rule.matchKey}</td>
                        <td>${rule.algorithmId}</td>
                        <c:if test="${module.moduleCode == 'GM' || module.moduleCode == 'CA'}">
                            <td>${rule.usagePurpose}</td>
                        </c:if>
                        <td>
                            <c:choose>
                                <c:when test="${rule.allowStatus == 'DENY'}"><span class="badge badge-deny">DENY</span></c:when>
                                <c:when test="${rule.allowStatus == 'CONDITIONAL'}"><span class="badge badge-cond">CONDITIONAL</span></c:when>
                                <c:otherwise><span class="badge badge-allow">ALLOW</span></c:otherwise>
                            </c:choose>
                        </td>
                        <c:if test="${module.moduleCode == 'GM' || module.moduleCode == 'CA'}">
                            <td class="regex-cell" title="${rule.codeNameRegex}">${rule.codeNameRegex}</td>
                            <td class="regex-cell" title="${rule.apiNameRegex}">${rule.apiNameRegex}</td>
                            <td>${rule.keyLenAllowed}</td>
                            <td>${empty rule.workMode ? rule.workModeAllowed : rule.workMode}</td>
                        </c:if>
                        <c:if test="${module.moduleCode == 'KM'}">
                            <td>${rule.keyType}</td>
                            <td>${rule.keyLenAllowed}</td>
                            <td>${rule.keyLenMinBits}</td>
                            <td class="regex-cell" title="${rule.genSourceAllowed}">${rule.genSourceAllowed}</td>
                            <td class="regex-cell" title="${rule.storageMediaAllowed}">${rule.storageMediaAllowed}</td>
                        </c:if>
                        <c:if test="${module.moduleCode == 'RV'}">
                            <td>${rule.workMode}</td>
                            <td class="regex-cell" title="${rule.randomSourceAllowed}">${rule.randomSourceAllowed}</td>
                            <td>${rule.ivLenAllowed}</td>
                            <td>${rule.ivRequired}</td>
                            <td>${rule.forbidFixed}</td>
                        </c:if>
                        <td class="regex-cell" title="${rule.standardCodes}">${rule.standardCodes}</td>
                        <td>${rule.priority}</td>
                    </tr>
                </c:forEach>
                </tbody>
            </table>
        </div>
    </div>
</div>
<script>
    document.querySelectorAll('.filter-chip').forEach(function (chip) {
        chip.addEventListener('click', function () {
            document.querySelectorAll('.filter-chip').forEach(function (c) { c.classList.remove('active'); });
            chip.classList.add('active');
            var status = chip.getAttribute('data-status');
            document.querySelectorAll('#ruleTable tbody tr').forEach(function (row) {
                row.style.display = (status === 'ALL' || row.getAttribute('data-status') === status) ? '' : 'none';
            });
        });
    });
</script>
</body>
</html>
