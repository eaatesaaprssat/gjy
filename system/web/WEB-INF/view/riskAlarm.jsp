<%@ page contentType="text/html;charset=UTF-8" language="java" %>
<%@ taglib prefix="c" uri="http://java.sun.com/jsp/jstl/core" %>
<%@ taglib prefix="fmt" uri="http://java.sun.com/jsp/jstl/fmt" %>
<%-- A running exploded deployment may still supply the original flat alarmList until its controller reloads. --%>
<%@ page import="com.util.RiskAlarmViewAdapter" %>
<% RiskAlarmViewAdapter.adaptLegacyList(request); %>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>风险告警处置 - 数据安全与密码应用安全自动化测评系统</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.10.0/font/bootstrap-icons.css">
    <style>
        :root {
            --primary-dark: #0F4C9E; --primary-main: #165DFF; --primary-light: #4080FF;
            --primary-bg: #F0F7FF; --text-dark: #1D2939; --text-gray: #667085; --border-blue: #C6E0FF;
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
        .card-pending { background:linear-gradient(135deg,#D92D20,#F04438); }
        .card-handled { background:linear-gradient(135deg,#039855,#12B76A); }
        .card-ignored { background:linear-gradient(135deg,#667085,#98A2B3); }
        .card-high { background:linear-gradient(135deg,#F79009,#FDB022); }
        .badge-high { background:#D92D20; }
        .badge-mid { background:#F79009; color:#1D2939; }
        .badge-low { background:#039855; }
        .desc-cell { max-width:280px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
        .filter-bar { background:#fff; border-radius:10px; border:1px solid var(--border-blue); padding:16px 20px; }
        .system-mark { display:inline-grid;place-items:center;width:32px;height:32px;margin-right:10px;border-radius:9px;background:#ebf2ff;color:#245dc1; }
        .risk-mix { display:inline-flex;gap:6px;white-space:nowrap; }
        .risk-mix span { padding:3px 8px;border-radius:6px;font-size:12px;font-weight:600; }
        .risk-high { color:#a02a23;background:#fff0ee; } .risk-mid { color:#884b00;background:#fff5df; } .risk-low { color:#116753;background:#e8f7f1; }
        .risk-summary td { white-space:nowrap; }
        .risk-summary .risk-number { color:#173e77;font-size:20px;font-weight:650;font-variant-numeric:tabular-nums; }
        .risk-detail-table td:last-child, .risk-detail-table th:last-child { position:sticky;right:0;background:#fff;min-width:220px;z-index:1; }
        .alarm-actions { display:flex;flex-wrap:wrap;gap:5px;align-items:center;white-space:nowrap; }
    </style>
<link rel="stylesheet" href="${pageContext.request.contextPath}/assets/app-layout.css">
</head>
<body>
<c:set var="activeNav" value="riskAlarm"/>
<%@ include file="shared/header.jspf" %>

<div class="app-shell">
    <div class="app-layout">
        <%@ include file="shared/sidebar.jspf" %>

        <div class="app-main">
            <div class="d-flex justify-content-between align-items-center mb-4">
                <h4 class="mb-0 text-dark"><i class="bi bi-exclamation-triangle me-2" style="color:var(--primary-main);"></i>风险告警处置</h4>
                <a href="${pageContext.request.contextPath}/dashboard" class="btn btn-outline-primary"><i class="bi bi-arrow-left me-1"></i>返回首页驾驶舱</a>
            </div>

            <div class="row g-3 mb-4">
                <div class="col-md-3"><div class="stat-card card-pending"><div class="d-flex justify-content-between"><div><p class="mb-1 opacity-75">待处置</p><h2 class="mb-0 fw-bold">${stat.pending}</h2></div><i class="bi bi-hourglass-split fs-1 opacity-75"></i></div></div></div>
                <div class="col-md-3"><div class="stat-card card-handled"><div class="d-flex justify-content-between"><div><p class="mb-1 opacity-75">已处置</p><h2 class="mb-0 fw-bold">${stat.handled}</h2></div><i class="bi bi-check-circle fs-1 opacity-75"></i></div></div></div>
                <div class="col-md-3"><div class="stat-card card-ignored"><div class="d-flex justify-content-between"><div><p class="mb-1 opacity-75">已忽略</p><h2 class="mb-0 fw-bold">${stat.ignored}</h2></div><i class="bi bi-slash-circle fs-1 opacity-75"></i></div></div></div>
                <div class="col-md-3"><div class="stat-card card-high"><div class="d-flex justify-content-between"><div><p class="mb-1 opacity-75">待处置高危</p><h2 class="mb-0 fw-bold">${stat.highPending}</h2></div><i class="bi bi-exclamation-octagon fs-1 opacity-75"></i></div></div></div>
            </div>

            <c:url var="overviewUrl" value="/riskAlarm"><c:if test="${filterHandleStatus != null}"><c:param name="handleStatus" value="${filterHandleStatus}"/></c:if><c:if test="${filterRiskLevel != null}"><c:param name="riskLevel" value="${filterRiskLevel}"/></c:if></c:url>
            <c:if test="${systemId != null}"><a class="d-inline-block mb-3 text-decoration-none" href="${overviewUrl}">← 返回系统风险列表</a></c:if>
            <c:if test="${multipleTasks && taskId != null}"><a class="d-inline-block mb-3 ms-3 text-decoration-none" href="${pageContext.request.contextPath}/riskAlarm?systemId=${systemId}&amp;handleStatus=${filterHandleStatus}&amp;riskLevel=${filterRiskLevel}">← 返回测评任务列表</a></c:if>
            <div class="filter-bar mb-3 d-flex flex-wrap align-items-center gap-3">
                <span class="text-secondary fw-medium"><i class="bi bi-funnel me-1"></i>筛选：</span>
                <a href="${pageContext.request.contextPath}/riskAlarm?systemId=${systemId}&amp;taskId=${taskId}" class="btn btn-sm ${filterHandleStatus == null && filterRiskLevel == null ? 'btn-primary-blue text-white' : 'btn-outline-secondary'}">全部</a>
                <a href="${pageContext.request.contextPath}/riskAlarm?systemId=${systemId}&amp;taskId=${taskId}&amp;handleStatus=0" class="btn btn-sm ${filterHandleStatus == 0 ? 'btn-primary-blue text-white' : 'btn-outline-secondary'}">待处置</a>
                <a href="${pageContext.request.contextPath}/riskAlarm?systemId=${systemId}&amp;taskId=${taskId}&amp;handleStatus=1" class="btn btn-sm ${filterHandleStatus == 1 ? 'btn-primary-blue text-white' : 'btn-outline-secondary'}">已处置</a>
                <a href="${pageContext.request.contextPath}/riskAlarm?systemId=${systemId}&amp;taskId=${taskId}&amp;handleStatus=2" class="btn btn-sm ${filterHandleStatus == 2 ? 'btn-primary-blue text-white' : 'btn-outline-secondary'}">已忽略</a>
                <span class="text-secondary mx-1">|</span>
                <a href="${pageContext.request.contextPath}/riskAlarm?systemId=${systemId}&amp;taskId=${taskId}&amp;riskLevel=1" class="btn btn-sm ${filterRiskLevel == 1 ? 'btn-danger' : 'btn-outline-danger'}">高危</a>
                <a href="${pageContext.request.contextPath}/riskAlarm?systemId=${systemId}&amp;taskId=${taskId}&amp;riskLevel=2" class="btn btn-sm ${filterRiskLevel == 2 ? 'btn-warning' : 'btn-outline-warning'}">中危</a>
                <a href="${pageContext.request.contextPath}/riskAlarm?systemId=${systemId}&amp;taskId=${taskId}&amp;riskLevel=3" class="btn btn-sm ${filterRiskLevel == 3 ? 'btn-success' : 'btn-outline-success'}">低危</a>
                <c:if test="${systemId != null && empty tasks}"><div class="ms-auto d-flex gap-2">
                    <button class="btn btn-sm btn-primary-blue text-white" onclick="batchHandle(1)"><i class="bi bi-check2-all me-1"></i>批量处置</button>
                    <button class="btn btn-sm btn-secondary" onclick="batchHandle(2)"><i class="bi bi-eye-slash me-1"></i>批量忽略</button>
                    <button class="btn btn-sm btn-danger" onclick="batchDelete()"><i class="bi bi-trash me-1"></i>批量删除</button>
                </div></c:if>
            </div>

            <div class="content-card p-4">
                <c:choose><c:when test="${systemId == null}">
                <h5 class="fw-semibold mb-3">业务系统风险概览</h5>
                <div class="table-responsive"><table class="table table-hover align-middle risk-summary">
                    <thead><tr><th>业务系统</th><th>测评任务数量</th><th>风险数量</th><th>风险等级分布</th><th>最近发现时间</th><th>操作</th></tr></thead>
                    <tbody><c:forEach items="${systems}" var="sys"><tr>
                        <td class="fw-semibold"><i class="bi bi-hdd-network system-mark" aria-hidden="true"></i><c:out value="${sys.systemName}" default="未关联业务系统"/></td>
                        <td>${sys.taskCount}</td>
                        <td class="risk-number">${sys.riskCount}</td>
                        <td><div class="risk-mix"><span class="risk-high">高危 ${sys.highCount}</span><span class="risk-mid">中危 ${sys.mediumCount}</span><span class="risk-low">低危 ${sys.lowCount}</span></div></td>
                        <td class="text-secondary"><c:out value="${sys.latestTime}" default="—"/></td>
                        <td><a class="btn btn-sm btn-outline-primary" href="${pageContext.request.contextPath}/riskAlarm?systemId=${sys.systemId}&amp;handleStatus=${filterHandleStatus}&amp;riskLevel=${filterRiskLevel}">查看详情 <i class="bi bi-chevron-right"></i></a></td>
                    </tr></c:forEach><c:if test="${empty systems}"><tr><td colspan="6" class="text-center text-secondary py-5">当前暂无风险告警</td></tr></c:if></tbody>
                </table></div>
                </c:when><c:when test="${not empty tasks}">
                <h5 class="fw-semibold mb-3">测评任务列表</h5>
                <div class="table-responsive"><table class="table table-hover align-middle risk-summary">
                    <thead><tr><th>测评任务</th><th>风险数量</th><th>风险等级分布</th><th>最近发现时间</th><th>操作</th></tr></thead>
                    <tbody><c:forEach items="${tasks}" var="task"><tr>
                        <td class="fw-semibold"><i class="bi bi-clipboard-check system-mark" aria-hidden="true"></i><c:out value="${task.taskName}" default="未关联测评任务"/></td>
                        <td class="risk-number">${task.riskCount}</td>
                        <td><div class="risk-mix"><span class="risk-high">高危 ${task.highCount}</span><span class="risk-mid">中危 ${task.mediumCount}</span><span class="risk-low">低危 ${task.lowCount}</span></div></td>
                        <td class="text-secondary"><c:out value="${task.latestTime}" default="—"/></td>
                        <td><a class="btn btn-sm btn-outline-primary" href="${pageContext.request.contextPath}/riskAlarm?systemId=${systemId}&amp;taskId=${task.taskId}&amp;handleStatus=${filterHandleStatus}&amp;riskLevel=${filterRiskLevel}">查看风险 <i class="bi bi-chevron-right"></i></a></td>
                    </tr></c:forEach></tbody>
                </table></div>
                </c:when><c:otherwise>
                <h5 class="fw-semibold mb-3"><c:out value="${alarmList[0].systemName}" default="业务系统"/> · 风险明细</h5>
                <div class="table-responsive risk-detail-table">
                    <table class="table table-hover align-middle">
                        <thead>
                        <tr>
                            <th><input type="checkbox" id="checkAll" onclick="toggleAll(this)"></th>
                            <th>序号</th>
                            <th>关联任务</th>
                            <th>风险等级</th>
                            <th>风险描述</th><th>检测来源</th><th>代码位置</th>
                            <th>处置状态</th>
                            <th>发现时间</th>
                            <th>操作</th>
                        </tr>
                        </thead>
                        <tbody>
                        <c:forEach items="${alarmList}" var="alarm" varStatus="rowStatus">
                            <tr>
                                <td><input type="checkbox" class="row-check" value="${alarm.id}"></td>
                                <td>${rowStatus.count}</td>
                                <td><c:out value="${alarm.taskName}" default="-"/></td>
                                <td>
                                    <c:choose>
                                        <c:when test="${alarm.riskLevel == 1}"><span class="badge badge-high">高危</span></c:when>
                                        <c:when test="${alarm.riskLevel == 2}"><span class="badge badge-mid">中危</span></c:when>
                                        <c:when test="${alarm.riskLevel == 3}"><span class="badge badge-low">低危</span></c:when>
                                    </c:choose>
                                </td>
                                <td style="min-width:8em;white-space:normal"><c:out value="${alarm.riskSummary}"/></td><td><c:out value="${alarm.detectionSource}"/></td><td><c:out value="${empty alarm.riskLocation ? '—' : alarm.riskLocation}"/></td>
                                <td>
                                    <c:choose>
                                        <c:when test="${alarm.handleStatus == 0}"><span class="text-danger">待处置</span></c:when>
                                        <c:when test="${alarm.handleStatus == 1}"><span class="text-success">已处置</span></c:when>
                                        <c:when test="${alarm.handleStatus == 2}"><span class="text-secondary">已忽略</span></c:when>
                                    </c:choose>
                                </td>
                                <td class="text-secondary"><fmt:formatDate value="${alarm.createTime}" pattern="yyyy-MM-dd HH:mm"/></td>
                                <td><div class="alarm-actions">
                                    <c:if test="${alarm.handleStatus == 0}">
                                        <button class="btn btn-sm btn-primary-blue text-white" onclick="openHandleModal(${alarm.id},1)">处置</button>
                                        <button class="btn btn-sm btn-secondary" onclick="openHandleModal(${alarm.id},2)">忽略</button>
                                    </c:if>
                                    <button class="btn btn-sm btn-outline-primary btn-detail"
                                            data-system="<c:out value='${alarm.systemName}'/>"
                                            data-task="<c:out value='${alarm.taskName}'/>"
                                            data-desc="<c:out value='${alarm.riskDesc}'/>"
                                            data-remark="<c:out value='${alarm.handleRemark}'/>">详情</button>
                                    <a href="${pageContext.request.contextPath}/riskAlarm/delete?id=${alarm.id}" class="btn btn-sm btn-danger" onclick="return confirmActionLink(this, '确定删除该告警？')">删除</a></div>
                                </td>
                            </tr>
                        </c:forEach>
                        <c:if test="${empty alarmList}">
                            <tr><td colspan="10" class="text-center text-secondary py-5"><i class="bi bi-shield-check fs-1 d-block mb-2"></i>当前暂无风险告警</td></tr>
                        </c:if>
                        </tbody>
                    </table>
                </div>
                </c:otherwise></c:choose>
            </div>
        </div>
    </div>
</div>

<!-- 处置弹窗 -->
<div class="modal fade" id="handleModal" tabindex="-1">
    <div class="modal-dialog">
        <div class="modal-content">
            <div class="modal-header" style="background:linear-gradient(90deg,var(--primary-dark),var(--primary-main));color:white">
                <h5 class="modal-title" id="handleModalTitle">告警处置</h5>
                <button type="button" class="btn-close btn-close-white" data-bs-dismiss="modal"></button>
            </div>
            <div class="modal-body">
                <form id="handleForm" method="post">
                    <input type="hidden" name="id" id="handleId">
                    <input type="hidden" name="handleStatus" id="handleStatus">
                    <div class="mb-3" id="handleRemarkGroup">
                        <label class="form-label">处置备注</label>
                        <textarea name="handleRemark" class="form-control" rows="3" placeholder="填写处置措施、整改说明等"></textarea>
                    </div>
                    <div class="mb-3" id="ignoreReasonGroup" hidden>
                        <label class="form-label" for="ignoreReason">忽略原因</label>
                        <select id="ignoreReason" name="handleRemark" class="form-select" disabled required>
                            <option value="">请选择忽略原因</option>
                            <option value="误报">误报</option><option value="系统需要">系统需要</option>
                        </select>
                    </div>
                    <div class="text-center"><button type="submit" class="btn btn-primary-blue text-white px-4">确认提交</button></div>
                </form>
            </div>
        </div>
    </div>
</div>

<!-- 详情弹窗 -->
<div class="modal fade" id="detailModal" tabindex="-1">
    <div class="modal-dialog modal-lg">
        <div class="modal-content">
            <div class="modal-header" style="background:linear-gradient(90deg,var(--primary-dark),var(--primary-main));color:white">
                <h5 class="modal-title">告警详情</h5>
                <button type="button" class="btn-close btn-close-white" data-bs-dismiss="modal"></button>
            </div>
            <div class="modal-body">
                <dl class="row mb-0">
                    <dt class="col-sm-3">业务系统</dt><dd class="col-sm-9" id="detailSystem"></dd>
                    <dt class="col-sm-3">关联任务</dt><dd class="col-sm-9" id="detailTask"></dd>
                    <dt class="col-sm-3">检测详情</dt><dd class="col-sm-9" id="detailDesc"></dd>
                    <dt class="col-sm-3">处置备注</dt><dd class="col-sm-9" id="detailRemark"></dd>
                </dl>
            </div>
        </div>
    </div>
</div>

<!-- 批量操作隐藏表单 -->
<form id="batchHandleForm" action="${pageContext.request.contextPath}/riskAlarm/batchHandle" method="post" style="display:none">
    <input type="hidden" name="ids" id="batchHandleIds">
    <input type="hidden" name="handleStatus" id="batchHandleStatus">
    <input type="hidden" name="handleRemark" id="batchHandleRemark">
</form>
<form id="batchDeleteForm" action="${pageContext.request.contextPath}/riskAlarm/batchDelete" method="post" style="display:none">
    <input type="hidden" name="ids" id="batchDeleteIds">
</form>

<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/js/bootstrap.bundle.min.js"></script>
<%@ include file="shared/confirmation.jspf" %>
<script>
    const ctx = '${pageContext.request.contextPath}';
    function toggleAll(el) { document.querySelectorAll('.row-check').forEach(c => c.checked = el.checked); }
    function getSelectedIds() {
        return Array.from(document.querySelectorAll('.row-check:checked')).map(c => c.value).join(',');
    }
    function openHandleModal(id, status) {
        document.querySelector('#handleForm [name="ids"]')?.remove();
        document.getElementById('handleForm').reset();
        document.getElementById('handleRemarkGroup').hidden = status === 2;
        document.querySelector('#handleRemarkGroup textarea').disabled = status === 2;
        document.getElementById('ignoreReasonGroup').hidden = status !== 2;
        document.getElementById('ignoreReason').disabled = status !== 2;
        document.getElementById('handleForm').action = ctx + '/riskAlarm/handle';
        document.getElementById('handleId').value = id;
        document.getElementById('handleStatus').value = status;
        document.getElementById('handleModalTitle').innerText = status === 1 ? '告警处置' : '忽略告警';
        new bootstrap.Modal(document.getElementById('handleModal')).show();
    }
    async function batchHandle(status) {
        const ids = getSelectedIds();
        if (!ids) { await showActionConfirmation({ title: '操作提示', message: '请先选择告警记录', notice: true }); return; }
        if (status === 2) {
            openHandleModal('', 2);
            const form = document.getElementById('handleForm');
            form.action = ctx + '/riskAlarm/batchHandle';
            const idsField = document.createElement('input');
            idsField.type = 'hidden'; idsField.name = 'ids'; idsField.value = ids;
            form.appendChild(idsField);
            document.getElementById('handleModalTitle').innerText = '批量忽略';
            return;
        }
        const remark = await showActionConfirmation({
            title: status === 1 ? '批量处置' : '批量忽略',
            message: status === 1 ? '填写批量处置备注（可选）' : '填写批量忽略原因（可选）',
            confirmLabel: '确认提交', input: true
        });
        if (remark === null) return;
        document.getElementById('batchHandleIds').value = ids;
        document.getElementById('batchHandleStatus').value = status;
        document.getElementById('batchHandleRemark').value = remark || '';
        document.getElementById('batchHandleForm').submit();
    }
    async function batchDelete() {
        const ids = getSelectedIds();
        if (!ids) { await showActionConfirmation({ title: '操作提示', message: '请先选择告警记录', notice: true }); return; }
        if (!await showActionConfirmation({ title: '批量删除', message: '确定批量删除选中的告警？', confirmLabel: '确定删除', danger: true })) return;
        document.getElementById('batchDeleteIds').value = ids;
        document.getElementById('batchDeleteForm').submit();
    }
    function showDetail(system, task, desc, remark) {
        document.getElementById('detailSystem').innerText = system || '-';
        document.getElementById('detailTask').innerText = task || '-';
        document.getElementById('detailDesc').innerText = desc || '-';
        document.getElementById('detailRemark').innerText = remark || '暂无';
        new bootstrap.Modal(document.getElementById('detailModal')).show();
    }
    document.querySelectorAll('.btn-detail').forEach(btn => {
        btn.addEventListener('click', () => showDetail(btn.dataset.system, btn.dataset.task, btn.dataset.desc, btn.dataset.remark));
    });
</script>
</body>
</html>
