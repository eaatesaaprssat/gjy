<%@ page contentType="text/html;charset=UTF-8" language="java" %>
<%@ taglib prefix="c" uri="http://java.sun.com/jsp/jstl/core" %>
<%@ taglib prefix="fmt" uri="http://java.sun.com/jsp/jstl/fmt" %>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>测评报告 - 数据安全与密码应用安全自动化测评系统</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.10.0/font/bootstrap-icons.css">
    <style>
        :root {
            --primary-dark: #0F4C9E; --primary-main: #165DFF; --primary-bg: #F0F7FF;
            --text-dark: #1D2939; --text-gray: #667085; --border-blue: #C6E0FF;
        }
        body { background-color: var(--primary-bg); font-family: "Microsoft YaHei", sans-serif; }
        .top-nav { background: linear-gradient(90deg, var(--primary-dark), var(--primary-main)); color: #fff; padding: 14px 30px; box-shadow: 0 2px 10px rgba(22,93,255,0.2); }
        .logout-btn { color:#fff; text-decoration:none; padding:4px 12px; border:1px solid #fff; border-radius:6px; }
        .logout-btn:hover { background:#fff; color:var(--primary-main); }
        .content-card { background:#fff; border-radius:12px; border:1px solid var(--border-blue); box-shadow:0 2px 12px rgba(22,93,255,0.08); }
        .sidebar-menu { background:#fff; border-radius:12px; border:1px solid var(--border-blue); padding:20px 0; }
        .menu-item { display:block; padding:12px 24px; color:var(--text-gray); text-decoration:none; transition:0.2s; }
        .menu-item.active { background:var(--primary-bg); color:var(--primary-main); border-left:4px solid var(--primary-main); }
        .menu-item:hover { background:var(--primary-bg); color:var(--primary-main); }
        .btn-primary-blue { background:linear-gradient(90deg,var(--primary-dark),var(--primary-main)); border:none; }
        .table thead tr { background:var(--primary-bg); }
        .table th { color:var(--primary-dark); border:none; }
        .stat-card { border-radius:12px; border:none; box-shadow:0 4px 16px rgba(22,93,255,0.12); color:#fff; padding:20px; }
        .card-total { background:linear-gradient(135deg,#0F4C9E,#165DFF); }
        .card-pass { background:linear-gradient(135deg,#039855,#12B76A); }
        .card-risk { background:linear-gradient(135deg,#F79009,#FDB022); }
        .conclusion-pass { color:#039855; font-weight:600; }
        .conclusion-fail { color:#D92D20; font-weight:600; }
        .info-banner { background:linear-gradient(135deg,#E8F3FF,#F0F7FF); border:1px solid var(--border-blue); border-radius:10px; padding:16px 20px; }
    </style>
<link rel="stylesheet" href="${pageContext.request.contextPath}/assets/app-layout.css">
</head>
<body>
<c:set var="activeNav" value="evalReport"/>
<%@ include file="shared/header.jspf" %>

<div class="app-shell">
    <div class="app-layout">
        <%@ include file="shared/sidebar.jspf" %>

        <div class="app-main">
            <div class="d-flex justify-content-between align-items-center mb-3">
                <h4 class="mb-0 text-dark"><i class="bi bi-file-text me-2" style="color:var(--primary-main);"></i>测评报告中心</h4>
                <a href="${pageContext.request.contextPath}/dashboard" class="btn btn-outline-primary"><i class="bi bi-arrow-left me-1"></i>返回首页驾驶舱</a>
            </div>

            <div class="info-banner mb-4">
                <div class="d-flex align-items-start gap-3">
                    <i class="bi bi-info-circle-fill fs-4" style="color:var(--primary-main);"></i>
                    <div>
                        <strong>报告说明</strong>
                        <p class="mb-0 text-secondary small">测评报告由已完成的测评任务自动生成，汇总被测系统的密码安全风险、告警明细及合规结论。可在详情页打印或导出存档。</p>
                    </div>
                </div>
            </div>

            <div class="row g-3 mb-4">
                <div class="col-md-4"><div class="stat-card card-total"><div class="d-flex justify-content-between"><div><p class="mb-1 opacity-75">已完成测评</p><h2 class="mb-0 fw-bold">${stat.total}</h2></div><i class="bi bi-clipboard-check fs-1 opacity-75"></i></div></div></div>
                <div class="col-md-4"><div class="stat-card card-pass"><div class="d-flex justify-content-between"><div><p class="mb-1 opacity-75">合规通过率</p><h2 class="mb-0 fw-bold">${stat.passRate}</h2></div><i class="bi bi-shield-check fs-1 opacity-75"></i></div></div></div>
                <div class="col-md-4"><div class="stat-card card-risk"><div class="d-flex justify-content-between"><div><p class="mb-1 opacity-75">累计风险项</p><h2 class="mb-0 fw-bold">${stat.riskCount}</h2></div><i class="bi bi-bug fs-1 opacity-75"></i></div></div></div>
            </div>

            <div class="content-card p-4">
                <h5 class="mb-3" style="color:var(--primary-dark);border-left:4px solid var(--primary-main);padding-left:12px;">测评报告列表</h5>
                <div class="table-responsive">
                    <table class="table table-hover align-middle">
                        <thead>
                        <tr>
                            <th>报告编号</th>
                            <th>被测系统</th>
                            <th>任务名称</th>
                            <th>完成时间</th>
                            <th>风险项</th>
                            <th>高危/中危/低危</th>
                            <th>待处置</th>
                            <th>测评结论</th>
                            <th>操作</th>
                        </tr>
                        </thead>
                        <tbody>
                        <c:forEach items="${reportList}" var="rpt">
                            <tr>
                                <td><code>RPT-${rpt.reportNumber}</code></td>
                                <td>${rpt.systemName}</td>
                                <td class="fw-medium">${rpt.taskName}</td>
                                <td class="text-secondary"><fmt:formatDate value="${rpt.finishTime}" pattern="yyyy-MM-dd HH:mm"/></td>
                                <td>${rpt.riskCount}</td>
                                <td>
                                    <span class="text-danger">${rpt.highCount}</span> /
                                    <span class="text-warning">${rpt.midCount}</span> /
                                    <span class="text-success">${rpt.lowCount}</span>
                                </td>
                                <td>
                                    <c:if test="${rpt.unhandledCount > 0}">
                                        <span class="badge bg-danger">${rpt.unhandledCount}</span>
                                    </c:if>
                                    <c:if test="${rpt.unhandledCount == 0}"><span class="text-secondary">0</span></c:if>
                                </td>
                                <td>
                                    <c:choose>
                                        <c:when test="${rpt.conclusion == '合规'}"><span class="conclusion-pass"><i class="bi bi-check-circle me-1"></i>合规</span></c:when>
                                        <c:when test="${rpt.conclusion == '部分完成' or rpt.conclusion == '需复核'}"><span style="color:#B54708;font-weight:600"><i class="bi bi-exclamation-circle me-1"></i><c:out value="${rpt.conclusion}"/></span></c:when>
                                        <c:otherwise><span class="conclusion-fail"><i class="bi bi-x-circle me-1"></i>存在风险</span></c:otherwise>
                                    </c:choose>
                                </td>
                                <td>
                                    <a href="${pageContext.request.contextPath}/evalReport/detail?taskId=${rpt.taskId}" class="btn btn-sm btn-primary-blue text-white">
                                        <i class="bi bi-eye me-1"></i>查看报告
                                    </a>
                                </td>
                            </tr>
                        </c:forEach>
                        <c:if test="${empty reportList}">
                            <tr><td colspan="9" class="text-center text-secondary py-5">
                                <i class="bi bi-file-earmark-x fs-1 d-block mb-2"></i>
                                暂无测评报告，请先在「测评任务管理」中执行并完成测评任务
                            </td></tr>
                        </c:if>
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
    </div>
</div>
<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/js/bootstrap.bundle.min.js"></script>
</body>
</html>
