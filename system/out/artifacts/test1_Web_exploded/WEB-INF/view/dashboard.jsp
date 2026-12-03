<%@ page contentType="text/html;charset=UTF-8" language="java" %>
<%@ taglib prefix="c" uri="http://java.sun.com/jsp/jstl/core" %>
<%@ taglib prefix="fmt" uri="http://java.sun.com/jsp/jstl/fmt" %>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>数据安全与密码应用安全测评系统 - 驾驶舱看板</title>
    <!-- 静态资源CDN -->
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.10.0/font/bootstrap-icons.css">
    <script src="https://cdn.jsdelivr.net/npm/echarts@5.4.3/dist/echarts.min.js"></script>
    <style>
        /* 全局蓝色主题变量统一管控 */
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
        /* 顶部蓝色导航栏 */
        .top-nav {
            background: linear-gradient(90deg, var(--primary-dark), var(--primary-main));
            color: #fff;
            padding: 14px 30px;
            box-shadow: 0 2px 10px rgba(22, 93, 255, 0.2);
        }
        /* 统计卡片样式 */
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
        /* 内容通用白色卡片 */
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
        /* 表格样式 */
        .table thead tr {
            background-color: var(--primary-bg);
        }
        .table th {
            color: var(--primary-dark);
            border: none;
        }
        /* 风险等级标签 */
        .badge-high {
            background-color: #D92D20;
        }
        .badge-mid {
            background-color: #F79009;
        }
        .badge-low {
            background-color: #039855;
        }
        /* 左侧侧边菜单 */
        .sidebar-menu {
            background: #fff;
            border-radius: 12px;
            border: 1px solid var(--border-blue);
            padding: 20px 0;
        }
        .menu-item {
            padding: 12px 24px;
            color: var(--text-gray);
            cursor: pointer;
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
</head>
<body>
<!-- 顶部蓝色导航栏（静态写死用户名、日期，替换session动态取值） -->
<div class="top-nav d-flex justify-content-between align-items-center">
    <div class="fs-4 fw-bold">
        <i class="bi bi-shield-lock-fill me-2"></i>数据安全与密码应用安全自动化测评系统
    </div>
    <div class="d-flex align-items-center gap-4">
        <span><i class="bi bi-person-circle me-1"></i>当前登录：管理员</span>
        <span><i class="bi bi-calendar3 me-1"></i><fmt:formatDate value="<%=new java.util.Date()%>" pattern="yyyy年MM月dd日"/></span>
    </div>
</div>

<div class="container-fluid mt-4 px-4">
    <div class="row gap-4">
        <!-- 左侧侧边导航菜单 -->
        <div class="col-lg-2">
            <div class="sidebar-menu">
                <div class="menu-item active">
                    <i class="bi bi-dashboard me-2"></i>首页驾驶舱
                </div>
                <div class="menu-item">
                    <i class="bi bi-pc-display me-2"></i>业务系统管理
                </div>
                <div class="menu-item">
                    <i class="bi bi-list-task me-2"></i>测评任务管理
                </div>
                <div class="menu-item">
                    <i class="bi bi-book me-2"></i>标准规则库
                </div>
                <div class="menu-item">
                    <i class="bi bi-exclamation-triangle me-2"></i>风险告警处置
                </div>
                <div class="menu-item">
                    <i class="bi bi-file-text me-2"></i>测评报告
                </div>
                <div class="menu-item">
                    <i class="bi bi-gear me-2"></i>系统设置
                </div>
            </div>
        </div>

        <!-- 主内容区域 -->
        <div class="col-lg-10">
            <h4 class="mb-4 text-dark">
                <i class="bi bi-bar-chart-line me-2" style="color: var(--primary-main);"></i>全局测评数据看板
            </h4>

            <!-- 四大蓝色渐变统计卡片（动态数据） -->
            <div class="row mb-4 g-4">
                <div class="col-md-3">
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
                <div class="col-md-3">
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
                <div class="col-md-3">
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
                <div class="col-md-3">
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

            <!-- 图表+风险告警表格双栏 -->
            <div class="row g-4">
                <!-- 风险等级环形饼图（动态数据） -->
                <div class="col-md-6">
                    <div class="content-card p-4">
                        <h5 class="card-title mb-4">风险等级整体分布</h5>
                        <div id="pieChart" style="height: 380px;"></div>
                    </div>
                </div>
                <!-- 未处置风险列表（动态数据） -->
                <div class="col-md-6">
                    <div class="content-card p-4 h-100">
                        <h5 class="card-title mb-4">未处置风险告警列表</h5>
                        <div class="table-responsive">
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
                                                <c:when test="${risk.riskLevel == 1}">
                                                    <span class="badge badge-high">高危</span>
                                                </c:when>
                                                <c:when test="${risk.riskLevel == 2}">
                                                    <span class="badge badge-mid">中危</span>
                                                </c:when>
                                                <c:when test="${risk.riskLevel == 3}">
                                                    <span class="badge badge-low">低危</span>
                                                </c:when>
                                                <c:otherwise>
                                                    <span class="badge bg-secondary">其他</span>
                                                </c:otherwise>
                                            </c:choose>
                                        </td>
                                        <td class="text-secondary text-truncate" style="max-width: 220px;" title="${risk.riskDesc}">
                                                ${risk.riskDesc}
                                        </td>
                                        <td class="text-secondary fs-7">
                                            <fmt:formatDate value="${risk.createTime}" pattern="yyyy-MM-dd HH:mm"/>
                                        </td>
                                    </tr>
                                </c:forEach>
                                </tbody>
                            </table>
                        </div>
                    </div>
                </div>
            </div>

            <!-- 预留扩展模块区域 -->
            <div class="mt-4">
                <div class="content-card p-4">
                    <h5 class="card-title mb-3">功能扩展预留区域</h5>
                    <p class="text-secondary mb-0">可扩展：近30天测评任务趋势折线图、密码安全问题TOP5柱状图、系统合规排行</p>
                </div>
            </div>
        </div>
    </div>
</div>

<script>
    // 环形饼图初始化（动态加载后端数据）
    var pieDom = document.getElementById('pieChart');
    var pieChart = echarts.init(pieDom);

    // 从后端获取风险分布数据（通过EL表达式转换为JSON）
    var pieData = JSON.parse('${riskDistributionStr}');

    var colorList = ['#D92D20','#F79009','#165DFF'];
    var option = {
        tooltip: {
            trigger: 'item',
            backgroundColor: 'rgba(15, 76, 158, 0.9)',
            textStyle: {color: '#fff'}
        },
        legend: {
            orient: 'vertical',
            left: 'left',
            textStyle: {color: '#1D2939'}
        },
        series: [{
            name: '风险数量',
            type: 'pie',
            radius: ['40%', '70%'],
            avoidLabelOverlap: false,
            itemStyle: {
                borderRadius: 6,
                color: function(params) {
                    return colorList[params.dataIndex] || '#667085'
                }
            },
            label: {
                show: false,
                position: 'center'
            },
            emphasis: {
                label: {
                    show: true,
                    fontSize: 16,
                    fontWeight: 'bold',
                    color: '#0F4C9E'
                }
            },
            labelLine: {
                show: true
            },
            data: pieData
        }]
    };
    pieChart.setOption(option);
    window.addEventListener('resize',()=>pieChart.resize());
</script>
</body>
</html>