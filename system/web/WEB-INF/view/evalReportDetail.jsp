<%@ page contentType="text/html;charset=UTF-8" language="java" %>
<%@ taglib prefix="c" uri="http://java.sun.com/jsp/jstl/core" %>
<%@ taglib prefix="fmt" uri="http://java.sun.com/jsp/jstl/fmt" %>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>测评报告详情 - RPT-${report.reportNumber}</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.10.0/font/bootstrap-icons.css">
    <style>
        :root { --primary-dark: #0F4C9E; --primary-main: #165DFF; --primary-bg: #F0F7FF; --border-blue: #C6E0FF; }
        body { background: var(--primary-bg); font-family: "Microsoft YaHei", sans-serif; }
        .report-header { background: linear-gradient(135deg, var(--primary-dark), var(--primary-main)); color: #fff; border-radius: 12px; padding: 32px; margin-bottom: 24px; }
        .report-section { background: #fff; border-radius: 12px; border: 1px solid var(--border-blue); padding: 24px; margin-bottom: 20px; box-shadow: 0 2px 12px rgba(22,93,255,0.08); }
        .section-title { color: var(--primary-dark); font-weight: 600; border-left: 4px solid var(--primary-main); padding-left: 12px; margin-bottom: 16px; }
        .info-row { display: flex; padding: 8px 0; border-bottom: 1px dashed #E4E7EC; }
        .info-label { width: 140px; color: #667085; flex-shrink: 0; }
        .info-value { color: #1D2939; font-weight: 500; }
        .conclusion-box { border-radius: 10px; padding: 20px; text-align: center; }
        .conclusion-pass { background: #ECFDF3; border: 2px solid #039855; color: #039855; }
        .conclusion-fail { background: #FEF3F2; border: 2px solid #D92D20; color: #D92D20; }
        .badge-high { background: #D92D20; }
        .badge-mid { background: #F79009; color: #1D2939; }
        .badge-low { background: #039855; }
        .table thead tr { background: var(--primary-bg); }
        .table th { color: var(--primary-dark); border: none; }
        .btn-primary-blue { background: linear-gradient(90deg, var(--primary-dark), var(--primary-main)); border: none; color: #fff; }
        .markdown-body { font-size: 14px; line-height: 1.7; color: #1D2939; }
        .markdown-body h1, .markdown-body h2, .markdown-body h3 { color: var(--primary-dark); margin-top: 1em; }
        .markdown-body pre { background: #F8FAFC; border: 1px solid #E4E7EC; border-radius: 8px; padding: 12px; overflow-x: auto; }
        .markdown-body code { background: #F2F4F7; padding: 2px 6px; border-radius: 4px; }
        @media print {
            .no-print { display: none !important; }
            body { background: #fff; }
            .report-section { box-shadow: none; border: 1px solid #ddd; }
        }
    </style>
<link rel="stylesheet" href="${pageContext.request.contextPath}/assets/app-layout.css">
</head>
<body>
<c:set var="activeNav" value="evalReport"/>
<%@ include file="shared/header.jspf" %>
<div class="app-shell"><div class="app-layout">
<%@ include file="shared/sidebar.jspf" %>
<div class="app-main report-content">
    <div class="no-print d-flex justify-content-between align-items-center mb-3">
        <a href="${pageContext.request.contextPath}/evalReport" class="btn btn-outline-primary"><i class="bi bi-arrow-left me-1"></i>返回报告列表</a>
        <div class="d-flex gap-2">
            <button class="btn btn-primary-blue" onclick="window.print()"><i class="bi bi-printer me-1"></i>打印报告</button>
            <a href="${pageContext.request.contextPath}/riskAlarm" class="btn btn-outline-danger"><i class="bi bi-exclamation-triangle me-1"></i>前往告警处置</a>
        </div>
    </div>

    <div class="report-header">
        <div class="d-flex justify-content-between align-items-start">
            <div>
                <h2 class="mb-2"><i class="bi bi-file-earmark-text me-2"></i>密码应用安全测评报告</h2>
                <p class="mb-0 opacity-75">报告编号：RPT-${report.reportNumber} | 数据安全与密码应用安全自动化测评系统</p>
            </div>
            <div class="text-end opacity-75">
                <div>生成时间</div>
                <fmt:formatDate value="<%=new java.util.Date()%>" pattern="yyyy-MM-dd HH:mm"/>
            </div>
        </div>
    </div>

    <!-- 基本信息 -->
    <div class="report-section">
        <h5 class="section-title">一、测评基本信息</h5>
        <div class="row">
            <div class="col-md-6">
                <div class="info-row"><span class="info-label">被测业务系统</span><span class="info-value">${report.systemName}</span></div>
                <div class="info-row"><span class="info-label">任务名称</span><span class="info-value">${report.taskName}</span></div>
                <div class="info-row"><span class="info-label">检测语言</span>
                    <span class="info-value">
                        <c:choose>
                            <c:when test="${not empty report.codeLanguages}">${report.codeLanguages}</c:when>
                            <c:otherwise>Java / C/C++ / Python / 配置（自动识别）</c:otherwise>
                        </c:choose>
                    </span>
                </div>
                <div class="info-row"><span class="info-label">任务创建时间</span><span class="info-value"><fmt:formatDate value="${report.createTime}" pattern="yyyy-MM-dd HH:mm:ss"/></span></div>
            </div>
            <div class="col-md-6">
                <div class="info-row"><span class="info-label">测评完成时间</span><span class="info-value"><fmt:formatDate value="${report.finishTime}" pattern="yyyy-MM-dd HH:mm:ss"/></span></div>
                <div class="info-row"><span class="info-label">检测风险总数</span><span class="info-value">${report.riskCount} 项</span></div>
                <div class="info-row"><span class="info-label">待处置告警</span><span class="info-value">${report.unhandledCount} 项</span></div>
            </div>
        </div>
    </div>

    <!-- 测评结论 -->
    <div class="report-section">
        <h5 class="section-title">二、测评结论</h5>
        <c:choose>
            <c:when test="${report.conclusion == '合规'}">
                <div class="conclusion-box conclusion-pass">
                    <i class="bi bi-shield-check fs-1 d-block mb-2"></i>
                    <h4 class="mb-1">测评结论：合规</h4>
                    <p class="mb-0">被测系统源码经自动化扫描，未发现密码算法及密钥长度方面的安全风险，符合当前配置的安全标准。</p>
                </div>
            </c:when>
            <c:when test="${report.conclusion == '部分完成'}">
                <div class="conclusion-box" style="background:#FFFAEB;color:#B54708;border:1px solid #FEDF89;">
                    <i class="bi bi-exclamation-circle fs-1 d-block mb-2"></i>
                    <h4 class="mb-1">测评结论：部分完成</h4>
                    <p class="mb-0">本次测评有检测阶段未完成或覆盖范围受限，请根据执行说明核对原因并补充检测。</p>
                </div>
            </c:when>
            <c:when test="${report.conclusion == '需复核'}">
                <div class="conclusion-box" style="background:#FFFAEB;color:#B54708;border:1px solid #FEDF89;">
                    <i class="bi bi-clipboard-check fs-1 d-block mb-2"></i>
                    <h4 class="mb-1">测评结论：需复核</h4>
                    <p class="mb-0">检测引擎已完成执行，分析副本或检测证据仍需复核。已记录 ${report.riskCount} 条风险告警，请结合下方说明和风险明细核验。</p>
                </div>
            </c:when>
            <c:otherwise>
                <div class="conclusion-box conclusion-fail">
                    <i class="bi bi-shield-exclamation fs-1 d-block mb-2"></i>
                    <h4 class="mb-1">测评结论：存在风险</h4>
                    <p class="mb-0">共记录 ${report.riskCount} 条告警（高危 ${report.highCount} / 中危 ${report.midCount} / 低危 ${report.lowCount}），请尽快处置并跟踪整改。</p>
                </div>
            </c:otherwise>
        </c:choose>
        <c:if test="${not empty report.evaluationNotes}">
            <div class="mt-3 p-3 rounded border" style="background:#F8FAFC;">
                <div class="fw-semibold mb-2">测评执行说明</div>
                <ul class="mb-0 text-secondary">
                    <c:forEach items="${report.evaluationNotes}" var="note"><li><c:out value="${note}"/></li></c:forEach>
                </ul>
            </div>
        </c:if>
    </div>

    <!-- 风险分布 -->
    <div class="report-section">
        <h5 class="section-title">三、风险等级分布</h5>
        <div class="row text-center g-3">
            <div class="col-md-4"><div class="p-3 rounded" style="background:#FEF3F2;"><h3 class="text-danger mb-1">${report.highCount}</h3><span class="text-secondary">高危风险</span></div></div>
            <div class="col-md-4"><div class="p-3 rounded" style="background:#FFFAEB;"><h3 class="text-warning mb-1">${report.midCount}</h3><span class="text-secondary">中危风险</span></div></div>
            <div class="col-md-4"><div class="p-3 rounded" style="background:#ECFDF3;"><h3 class="text-success mb-1">${report.lowCount}</h3><span class="text-secondary">低危风险</span></div></div>
        </div>
    </div>

    <!-- 风险明细 -->
    <div class="report-section">
        <h5 class="section-title">四、风险告警明细</h5>
        <p class="text-secondary">告警 ${empty report.riskList ? 0 : report.riskList.size()} 条 · 已定位代码位置 ${report.locatedRiskCount} 处</p>
        <c:if test="${not empty report.riskList}">
            <div class="table-responsive">
                <table class="table table-hover align-middle">
                    <thead>
                    <tr><th>序号</th><th>风险等级</th><th>风险描述</th><th>检测来源</th><th>代码位置</th><th>处置状态</th><th>发现时间</th></tr>
                    </thead>
                    <tbody>
                    <c:forEach items="${report.riskList}" var="risk" varStatus="st">
                        <tr>
                            <td>${st.index + 1}</td>
                            <td>
                                <c:choose>
                                    <c:when test="${risk.riskLevel == 1}"><span class="badge badge-high">高危</span></c:when>
                                    <c:when test="${risk.riskLevel == 2}"><span class="badge badge-mid">中危</span></c:when>
                                    <c:when test="${risk.riskLevel == 3}"><span class="badge badge-low">低危</span></c:when>
                                </c:choose>
                            </td>
                            <td style="min-width:13em;white-space:normal"><c:out value="${risk.riskSummary}"/><details class="mt-1 small"><summary>检测依据</summary><c:out value="${risk.riskDesc}"/></details></td><td><c:out value="${risk.detectionSource}"/></td><td><c:out value="${empty risk.riskLocation ? '—' : risk.riskLocation}"/></td>
                            <td>
                                <c:choose>
                                    <c:when test="${risk.handleStatus == 0}"><span class="text-danger">待处置</span></c:when>
                                    <c:when test="${risk.handleStatus == 1}"><span class="text-success">已处置</span></c:when>
                                    <c:when test="${risk.handleStatus == 2}"><span class="text-secondary">已忽略</span></c:when>
                                </c:choose>
                            </td>
                            <td class="text-secondary"><fmt:formatDate value="${risk.createTime}" pattern="yyyy-MM-dd HH:mm"/></td>
                        </tr>
                    </c:forEach>
                    </tbody>
                </table>
            </div>
        </c:if>
        <c:if test="${empty report.riskList}">
            <p class="text-secondary text-center py-3 mb-0"><i class="bi bi-check-circle text-success me-1"></i>本次测评未检出风险项</p>
        </c:if>
    </div>

    <div class="report-section">
        <h5 class="section-title">五、性能诊断</h5>
        <c:choose>
            <c:when test="${not empty performanceDiagnostics}">
                <ul class="text-secondary mb-0">
                    <c:forEach items="${performanceDiagnostics}" var="diagnostic">
                        <li><c:out value="${diagnostic}"/></li>
                    </c:forEach>
                </ul>
            </c:when>
            <c:otherwise><p class="text-secondary mb-0">本次报告未记录性能诊断数据。</p></c:otherwise>
        </c:choose>
    </div>

    <div class="text-center text-secondary small no-print mt-3">
        <hr>
        本报告由数据安全与密码应用安全自动化测评系统自动生成，仅供内部安全评估参考。
    </div>
</div></div></div>
</body>
</html>
