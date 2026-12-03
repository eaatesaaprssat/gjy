<%@ page contentType="text/html;charset=UTF-8" language="java" %>
<%@ taglib prefix="c" uri="http://java.sun.com/jsp/jstl/core" %>
<%@ taglib prefix="fmt" uri="http://java.sun.com/jsp/jstl/fmt" %>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>数据安全与密码应用安全测评系统 - 驾驶舱看板</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.10.0/font/bootstrap-icons.css">
    <script src="https://cdn.jsdelivr.net/npm/echarts@5.4.3/dist/echarts.min.js"></script>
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
        }
        .top-nav {
            background: linear-gradient(90deg, var(--primary-dark), var(--primary-main));
            color: #fff;
            padding: 14px 30px;
            box-shadow: 0 2px 10px rgba(22, 93, 255, 0.2);
        }
        .logout-btn {
            color:#fff;
            text-decoration:none;
            padding:4px 12px;
            border:1px solid #fff;
            border-radius:6px;
        }
        .logout-btn:hover {
            background:#fff;
            color:var(--primary-main);
        }
        .stat-card {
            border-radius: 12px;
            border: none;
            box-shadow: 0 4px 16px rgba(22, 93, 255, 0.12);
            overflow: hidden;
            transition: all 0.3s ease;
        }
        .stat-card:hover {
            transform: translateY(-5px);
            box-shadow: 0 8px 24px rgba(22, 93, 255, 0.18);
        }
        .card-blue-1 {
            background: linear-gradient(135deg, #0F4C9E, #165DFF);
            color: #fff;
        }
        .card-blue-2 {
            background: linear-gradient(135deg, #1967D2, #337EFF);
            color: #fff;
        }
        .card-blue-3 {
            background: linear-gradient(135deg, #2B7DE9, #599DFF);
            color: #fff;
        }
        .card-blue-4 {
            background: linear-gradient(135deg, #4080FF, #7CB3FF);
            color: #fff;
        }
        .stat-icon {
            font-size: 36px;
            opacity: 0.85;
        }
        .content-card {
            background: #ffffff;
            border-radius: 12px;
            border: 1px solid var(--border-blue);
            box-shadow: 0 2px 12px rgba(22, 93, 255, 0.08);
        }
        .card-title {
            color: var(--primary-dark);
            font-weight: 600;
            border-left: 4px solid var(--primary-main);
            padding-left: 12px;
        }
        .table thead tr {
            background-color: var(--primary-bg);
        }
        .table th {
            color: var(--primary-dark);
            border: none;
        }
        .badge-high {
            background-color: #D92D20;
        }
        .badge-mid {
            background-color: #F79009;
        }
        .badge-low {
            background-color: #039855;
        }
        .sidebar-menu {
            background: #fff;
            border-radius: 12px;
            border: 1px solid var(--border-blue);
            padding: 20px 0;
        }
        .menu-item {
            display: block;
            padding: 12px 24px;
            color: var(--text-gray);
            text-decoration: none;
            transition: 0.2s;
        }
        .menu-item.active {
            background-color: var(--primary-bg);
            color: var(--primary-main);
            border-left: 4px solid var(--primary-main);
        }
        .menu-item:hover {
            background-color: var(--primary-bg);
            color: var(--primary-main);
        }
    </style>
    <link rel="stylesheet" href="${pageContext.request.contextPath}/assets/dashboard.css">
<link rel="stylesheet" href="${pageContext.request.contextPath}/assets/app-layout.css">
</head>
<body>
<c:set var="activeNav" value="dashboard"/>
<%@ include file="shared/header.jspf" %>

<div class="app-shell">
    <div class="app-layout">
        <%@ include file="shared/sidebar.jspf" %>

        <main class="app-main dashboard-main">
            <h4 class="dashboard-title text-dark">
                <i class="bi bi-bar-chart-line me-2" style="color: var(--primary-main);"></i>全局测评数据看板
            </h4>

            <div class="dashboard-stats">
                <div>
                    <div class="stat-card card-blue-1 p-4">
                        <div class="d-flex justify-content-between align-items-center">
                            <div>
                                <p class="mb-1 opacity-75">被测业务系统总数</p>
                                <h2 class="mb-0 fw-bold">${stat.systemTotal}</h2>
                            </div>
                            <div class="stat-icon">
                                <i class="bi bi-server"></i>
                            </div>
                        </div>
                    </div>
                </div>
                <div>
                    <div class="stat-card card-blue-2 p-4">
                        <div class="d-flex justify-content-between align-items-center">
                            <div>
                                <p class="mb-1 opacity-75">待处置高危风险</p>
                                <h2 class="mb-0 fw-bold">${stat.highRiskTotal}</h2>
                            </div>
                            <div class="stat-icon">
                                <i class="bi bi-exclamation-circle"></i>
                            </div>
                        </div>
                    </div>
                </div>
                <div>
                    <div class="stat-card card-blue-3 p-4">
                        <div class="d-flex justify-content-between align-items-center">
                            <div>
                                <p class="mb-1 opacity-75">本月测评任务</p>
                                <h2 class="mb-0 fw-bold">${stat.taskTotal}</h2>
                            </div>
                            <div class="stat-icon">
                                <i class="bi bi-clipboard-check"></i>
                            </div>
                        </div>
                    </div>
                </div>
                <div>
                    <div class="stat-card card-blue-4 p-4">
                        <div class="d-flex justify-content-between align-items-center">
                            <div>
                                <p class="mb-1 opacity-75">系统合规占比</p>
                                <h2 class="mb-0 fw-bold">${stat.complianceRate}</h2>
                            </div>
                            <div class="stat-icon">
                                <i class="bi bi-shield-check"></i>
                            </div>
                        </div>
                    </div>
                </div>
            </div>

            <div class="dashboard-analysis">
                <section class="content-card dashboard-chart p-4" aria-label="风险等级整体分布">
                        <h5 class="card-title mb-4">风险等级整体分布</h5>
                        <div id="pieChart"></div>
                </section>
                <section class="content-card dashboard-alerts p-4" aria-label="未处置风险告警列表">
                        <div class="panel-heading d-flex justify-content-between align-items-center mb-4">
                            <h5 class="card-title mb-0">未处置风险告警列表</h5>
                            <a href="${pageContext.request.contextPath}/riskAlarm" class="btn btn-sm btn-outline-primary">前往处置 <i class="bi bi-arrow-right"></i></a>
                        </div>
                        <div class="table-responsive alert-table-scroll" tabindex="0" aria-label="未处置风险明细，可滚动查看">
                            <table class="table table-hover align-middle">
                                <thead>
                                <tr>
                                    <th>业务系统</th>
                                    <th>风险等级</th>
                                    <th>风险描述</th>
                                    <th>发现时间</th>
                                </tr>
                                </thead>
                                <tbody>
                                <c:forEach items="${riskAlerts}" var="risk">
                                    <tr>
                                        <td class="text-dark fw-medium">${risk.systemName}</td>
                                        <td>
                                            <c:choose>
                                                <c:when test="${risk.riskLevel == 1}"><span class="badge badge-high">高危</span></c:when>
                                                <c:when test="${risk.riskLevel == 2}"><span class="badge badge-mid">中危</span></c:when>
                                                <c:when test="${risk.riskLevel == 3}"><span class="badge badge-low">低危</span></c:when>
                                                <c:otherwise><span class="badge bg-secondary">其他</span></c:otherwise>
                                            </c:choose>
                                        </td>
                                        <td class="text-secondary text-truncate" style="max-width: 220px;" title="${risk.riskDesc}">${risk.riskDesc}</td>
                                        <td class="text-secondary fs-7"><fmt:formatDate value="${risk.createTime}" pattern="yyyy-MM-dd HH:mm"/></td>
                                    </tr>
                                </c:forEach>
                                <c:if test="${empty riskAlerts}">
                                    <tr><td colspan="4" class="empty-alerts">暂无未处置风险告警</td></tr>
                                </c:if>
                                </tbody>
                            </table>
                        </div>
                </section>
            </div>
        </main>
    </div>
</div>

<script>
    var pieDom = document.getElementById('pieChart');
    var pieChart = echarts.init(pieDom);
    var pieData = JSON.parse('${riskDistributionStr}');
    var colorList = ['#D92D20','#F79009','#165DFF'];
    var option = {
        tooltip: {
            trigger: 'item',
            backgroundColor: 'rgba(15, 76, 158, 0.9)',
            textStyle: {color: '#fff'}
        },
        legend: {
            orient: 'horizontal',
            left: 'center',
            bottom: 12,
            textStyle: {color: '#1D2939'}
        },
        series: [{
            name: '风险数量',
            type: 'pie',
            radius: ['40%', '70%'],
            center: ['50%', '44%'],
            avoidLabelOverlap: false,
            itemStyle: {
                borderRadius: 6,
                color: function(params) {
                    return colorList[params.dataIndex] || '#667085'
                }
            },
            label: {show: false, position: 'center'},
            emphasis: {label: {show: true, fontSize: 16, fontWeight: 'bold', color: '#0F4C9E'}},
            labelLine: {show: true},
            data: pieData
        }]
    };
    pieChart.setOption(option);
    window.addEventListener('resize',()=>pieChart.resize());
    if (window.ResizeObserver) {
        new ResizeObserver(function () { pieChart.resize(); }).observe(pieDom);
    }
</script>
</body>
</html>
