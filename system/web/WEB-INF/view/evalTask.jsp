<%@ page contentType="text/html;charset=UTF-8" language="java" %>
<%@ taglib prefix="c" uri="http://java.sun.com/jsp/jstl/core" %>
<%@ taglib prefix="fmt" uri="http://java.sun.com/jsp/jstl/fmt" %>
<%@ taglib prefix="fn" uri="http://java.sun.com/jsp/jstl/functions" %>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>测评任务管理 - 数据安全与密码应用安全自动化测评系统</title>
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
        .sidebar-menu {
            background: #fff;
            border-radius: 12px;
            border: 1px solid var(--border-blue);
            padding: 20px 0;
        }
        .menu-item {
            display:block;
            padding: 12px 24px;
            color: var(--text-gray);
            cursor: pointer;
            transition: 0.2s;
            text-decoration: none;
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
        .btn-primary-blue {
            background: linear-gradient(90deg, var(--primary-dark), var(--primary-main));
            border: none;
        }
        .table thead tr {
            background-color: var(--primary-bg);
        }
        .table th {
            color: var(--primary-dark);
            border: none;
        }
        .task-actions {
            display: inline-flex;
            align-items: center;
            gap: 8px;
            white-space: nowrap;
        }
        .task-actions .task-unavailable:disabled {
            background: #eef1f5;
            border-color: #d7dee8;
            color: #566479;
            opacity: 1;
        }
    </style>
<link rel="stylesheet" href="${pageContext.request.contextPath}/assets/app-layout.css">
</head>
<body>
<c:set var="activeNav" value="evalTask"/>
<%@ include file="shared/header.jspf" %>

<div class="app-shell">
    <div class="app-layout">
        <!-- 侧边栏 -->
        <%@ include file="shared/sidebar.jspf" %>

        <!-- 主内容 -->
        <div class="app-main">
            <!-- 顶部：标题 + 返回按钮 + 新建按钮 -->
            <div class="d-flex justify-content-between align-items-center mb-4">
                <h4 class="mb-0 text-dark">
                    <i class="bi bi-list-task me-2" style="color: var(--primary-main);"></i>测评任务列表
                </h4>
                <div class="d-flex gap-3">
                    <a href="${pageContext.request.contextPath}/dashboard" class="btn btn-outline-primary">
                        <i class="bi bi-arrow-left me-1"></i>返回首页驾驶舱
                    </a>
                    <button class="btn btn-primary-blue text-white" data-bs-toggle="modal" data-bs-target="#addTaskModal">
                        <i class="bi bi-plus-circle me-1"></i>新建测评任务
                    </button>
                </div>
            </div>

            <!-- 顶部全局提示框 -->
            <c:if test="${msg != null}">
                <c:choose>
                    <c:when test="${fn:contains(msg,'✅')}">
                        <div class="alert alert-success alert-dismissible fade show" role="alert">
                                ${msg}
                            <button type="button" class="btn-close" data-bs-dismiss="alert" aria-label="Close"></button>
                        </div>
                    </c:when>
                    <c:when test="${fn:contains(msg,'⚠️')}">
                        <div class="alert alert-warning alert-dismissible fade show" role="alert">
                                ${msg}
                            <button type="button" class="btn-close" data-bs-dismiss="alert" aria-label="Close"></button>
                        </div>
                    </c:when>
                    <c:otherwise>
                        <div class="alert alert-danger alert-dismissible fade show" role="alert">
                                ${msg}
                            <button type="button" class="btn-close" data-bs-dismiss="alert" aria-label="Close"></button>
                        </div>
                    </c:otherwise>
                </c:choose>
            </c:if>

            <div class="content-card p-4">
                <form id="nameQueryForm" method="get" action="${pageContext.request.contextPath}/evalTask" class="d-flex justify-content-end gap-2 mb-3">
                    <input type="search" class="form-control" style="max-width:260px" name="taskName" placeholder="输入完整测评任务名称" value="<c:out value='${taskNameQuery}'/>" aria-label="测评任务名称">
                    <button class="btn btn-primary-blue text-white" type="submit">查询</button>
                    <a href="${pageContext.request.contextPath}/evalTask" class="btn btn-outline-secondary" id="nameQueryReset">重置</a>
                </form>
                <div class="table-responsive">
                    <table id="nameQueryTable" data-name-column="3" class="table table-hover align-middle">
                        <thead>
                        <tr>
                            <th>序号</th>
                            <th>所属业务系统</th>
                            <th>任务名称</th>
                            <th>配置接入状态</th>
                            <th>任务状态</th>
                            <th>创建时间</th>
                            <th>完成时间</th>
                            <th>操作</th>
                        </tr>
                        </thead>
                        <tbody>
                        <c:forEach items="${taskList}" var="task" varStatus="rowStatus">
                            <tr data-task-id="${task.id}" data-task-status="${task.taskStatus}" data-can-run="${not task.demo and task.bizSystem.accessStatus == 1}">
                                <td>${rowStatus.count}</td>
                                <td><c:out value="${task.bizSystem.systemName}"/></td>
                                <td data-query-name="<c:out value='${task.taskName}'/>"><c:out value="${task.taskName}"/><c:if test="${task.demo}"><span class="badge bg-light text-secondary ms-2">演示</span></c:if></td>
                                <td>
                                    <c:choose>
                                        <c:when test="${task.catalogConnected}"><span class="text-success">已接入</span></c:when>
                                        <c:when test="${task.taskStatus == 2}"><span class="text-secondary">接入前已执行</span></c:when>
                                        <c:otherwise><span class="text-secondary">创建时未接入</span></c:otherwise>
                                    </c:choose>
                                </td>
                                <td class="task-status" aria-live="polite">
                                    <c:choose>
                                        <c:when test="${task.taskStatus == 0}">待执行</c:when>
                                        <c:when test="${task.taskStatus == 1}">执行中</c:when>
                                        <c:when test="${task.taskStatus == 2}">已完成</c:when>
                                        <c:when test="${task.taskStatus == 3}">失败<c:if test="${not empty task.failureMessage}"><div class="small text-danger"><c:out value="${task.failureMessage}"/></div></c:if></c:when>
                                    </c:choose>
                                </td>
                                <td><fmt:formatDate value="${task.createTime}" pattern="yyyy-MM-dd HH:mm"/></td>
                                <td class="task-finish-time">
                                    <c:if test="${task.finishTime != null}">
                                        <fmt:formatDate value="${task.finishTime}" pattern="yyyy-MM-dd HH:mm"/>
                                    </c:if>
                                    <c:if test="${task.finishTime == null}">--</c:if>
                                </td>
                                <td>
                                    <div class="task-actions">
                                        <c:choose>
                                            <c:when test="${task.demo}">
                                                <button type="button" class="btn btn-sm task-unavailable" disabled title="演示任务仅供查看">无法执行</button>
                                            </c:when>
                                            <c:when test="${task.bizSystem.accessStatus == 1 and (task.taskStatus == 0 or task.taskStatus == 3)}">
                                                <button type="button" onclick="openEvalResult(event, ${task.id})" class="btn btn-sm btn-primary-blue">执行测评</button>
                                            </c:when>
                                            <c:otherwise>
                                                <button type="button" class="btn btn-sm task-unavailable" disabled>${task.taskStatus == 2 ? '测评完成' : (task.taskStatus == 1 ? '执行中' : '无法测评')}</button>
                                            </c:otherwise>
                                        </c:choose>
                                        <a href="${pageContext.request.contextPath}/evalReport/detail?taskId=${task.id}" class="btn btn-sm btn-outline-primary task-report-link" ${task.taskStatus == 2 ? '' : 'hidden'}>查看报告</a>
                                        <a href="${pageContext.request.contextPath}/evalTask/delete?id=${task.id}" class="btn btn-sm btn-outline-danger task-delete" ${task.taskStatus == 1 ? 'hidden' : ''} onclick="return confirmActionLink(this, '确定删除任务？')">删除</a>
                                    </div>
                                </td>
                            </tr>
                        </c:forEach>
                        <tr id="nameQueryEmpty" hidden><td colspan="20" class="text-center text-secondary py-4">没有匹配的记录</td></tr>
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
    </div>
</div>

<!-- 新增任务弹窗 -->
<div class="modal fade" id="addTaskModal" tabindex="-1" aria-hidden="true">
    <div class="modal-dialog modal-lg">
        <div class="modal-content">
            <div class="modal-header" style="background:linear-gradient(90deg, var(--primary-dark), var(--primary-main));color:white">
                <h5>新建测评任务</h5>
                <button class="btn-close btn-close-white" data-bs-dismiss="modal"></button>
            </div>
            <div class="modal-body">
                <form id="addTaskForm" action="${pageContext.request.contextPath}/evalTask/add" method="post">
                    <div class="mb-3">
                        <label class="form-label">选择已上传源码或 SQL 的业务系统</label>
                        <select name="systemId" class="form-select" required>
                            <option value="">请选择</option>
                            <c:forEach items="${accessSysList}" var="sys">
                                <option value="${sys.id}"><c:out value="${sys.systemName}"/></option>
                            </c:forEach>
                        </select>
                        <small class="text-secondary">仅展示已上传源码或 SQL 的业务系统。上传对应敏感数据配置后，任务显示<span class="text-nowrap">“已接入”。</span></small>
                    </div>
                    <div class="mb-3">
                        <label class="form-label">任务名称</label>
                        <input type="text" id="taskNameInput" name="taskName" class="form-control" required maxlength="100" aria-describedby="taskNameFeedback" placeholder="输入测评任务名称">
                        <div id="taskNameFeedback" class="invalid-feedback" aria-live="polite"></div>
                    </div>
                    <div class="text-center mt-3">
                        <button type="submit" class="btn btn-primary-blue px-4 text-white">创建任务</button>
                    </div>
                </form>
            </div>
        </div>
    </div>
</div>

<!-- 【新增：测评结果弹窗】执行测评后弹出展示详情 -->
<div class="modal fade" id="evalResultModal" tabindex="-1" aria-hidden="true">
    <div class="modal-dialog modal-lg">
        <div class="modal-content">
            <div class="modal-header" style="background:linear-gradient(90deg, var(--primary-dark), var(--primary-main));color:white">
                <h5>测评结果详情</h5>
                <button class="btn-close btn-close-white" data-bs-dismiss="modal"></button>
            </div>
            <div class="modal-body">
                <!-- 结果总提示 -->
                <div id="resultTip" class="alert"></div>
            </div>
            <div class="modal-footer">
                <a id="viewReportBtn" href="#" class="btn btn-outline-primary me-auto" style="display:none">查看测评报告</a>
                <button type="button" class="btn btn-primary-blue" data-bs-dismiss="modal">关闭</button>
            </div>
        </div>
    </div>
</div>

<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/js/bootstrap.bundle.min.js"></script>
<%@ include file="shared/confirmation.jspf" %>
<script src="https://cdn.jsdelivr.net/npm/axios@0.27.2/dist/axios.min.js"></script>
<script>
    const taskForm = document.getElementById('addTaskForm');
    const taskNameInput = document.getElementById('taskNameInput');
    const taskNameFeedback = document.getElementById('taskNameFeedback');
    let taskNameVersion = 0;

    function setTaskNameError(message) {
        taskNameInput.setCustomValidity(message);
        taskNameInput.classList.toggle('is-invalid', Boolean(message));
        taskNameFeedback.textContent = message;
    }

    taskNameInput.addEventListener('input', () => {
        taskNameVersion++;
        setTaskNameError('');
    });

    async function validateTaskName() {
        const version = ++taskNameVersion;
        const name = taskNameInput.value.trim();
        if (!name) {
            setTaskNameError('请输入任务名称');
            return false;
        }
        try {
            const response = await axios.get('${pageContext.request.contextPath}/evalTask/api/name-exists', {
                params: { name }, timeout: 10000
            });
            if (version !== taskNameVersion) return false;
            if (typeof response.data.exists !== 'boolean') throw new Error('Invalid response');
            setTaskNameError(response.data.exists ? '该任务名称已存在，请使用其他名称' : '');
            return !response.data.exists;
        } catch (error) {
            if (version === taskNameVersion) setTaskNameError('任务名称校验失败，请稍后重试');
            return false;
        }
    }

    taskNameInput.addEventListener('blur', validateTaskName);
    taskForm.addEventListener('submit', async event => {
        event.preventDefault();
        const button = taskForm.querySelector('button[type="submit"]');
        if (button.disabled) return;
        button.disabled = true;
        try {
            if (await validateTaskName() && taskForm.checkValidity()) {
                taskNameInput.value = taskNameInput.value.trim();
                taskForm.submit();
            } else {
                taskNameInput.reportValidity();
            }
        } finally {
            button.disabled = false;
        }
    });

    // 测评结果弹窗实例
    const evalModal = new bootstrap.Modal(document.getElementById('evalResultModal'));

    // 点击执行测评
    async function openEvalResult(event, taskId){
        const clickedButton = event.currentTarget;
        const confirmed = await showActionConfirmation({
            title: '执行测评',
            message: '确认开始执行密码安全检测？',
            confirmLabel: '开始检测'
        });
        if (!confirmed || clickedButton.disabled) return;
        const ctx = '${pageContext.request.contextPath}';
        const row = clickedButton.closest('tr');
        updateTaskRow(row, { taskStatus: 1 });
        row.dataset.showResult = 'true';
        row.querySelector('.task-finish-time').textContent = '--';
        clickedButton.disabled = true;
        clickedButton.innerHTML = '<span class="spinner-border spinner-border-sm me-1"></span>测评执行中';
        try {
            const res = await axios.post(ctx + '/evalTask/api/start?taskId=' + encodeURIComponent(taskId));
            if (!res.data.success) {
                row.dataset.showResult = 'false';
                await showActionConfirmation({ title: '任务未启动', message: res.data.msg, notice: true, danger: true });
            }
        } catch (err) {
            await showActionConfirmation({ title: '连接提示', message: '任务提交状态暂未确认，正在同步任务状态。', notice: true });
        }
        await refreshTask(row);
    }

    function updateTaskRow(row, data) {
        const state = Number(data.taskStatus);
        row.dataset.taskStatus = String(state);
        row.querySelector('.task-status').textContent = state === 3 ? data.msg : ['待执行', '执行中', '已完成', '失败'][state];
        if (data.finishTime) {
            const date = new Date(data.finishTime);
            const pad = value => String(value).padStart(2, '0');
            row.querySelector('.task-finish-time').textContent = date.getFullYear() + '-' + pad(date.getMonth() + 1) + '-' + pad(date.getDate()) + ' ' + pad(date.getHours()) + ':' + pad(date.getMinutes());
        }
        const button = row.querySelector('.task-actions button');
        const runnable = (state === 0 || state === 3) && row.dataset.canRun === 'true';
        button.disabled = !runnable;
        button.textContent = state === 2 ? '测评完成' : state === 1 ? '执行中' : runnable ? '执行测评' : '无法测评';
        button.classList.toggle('btn-primary-blue', runnable);
        button.classList.toggle('task-unavailable', !runnable);
        button.onclick = runnable ? event => openEvalResult(event, row.dataset.taskId) : null;
        row.querySelector('.task-report-link').hidden = state !== 2;
        row.querySelector('.task-delete').hidden = state === 1;
    }

    async function refreshTask(row) {
        if (row.dataset.polling === 'true') return;
        row.dataset.polling = 'true';
        try {
            const response = await axios.get('${pageContext.request.contextPath}/evalTask/api/status', {
                params: { taskId: row.dataset.taskId }, timeout: 15000
            });
            const data = response.data;
            if (typeof data.taskStatus !== 'number') return;
            updateTaskRow(row, data);
            if (data.taskStatus !== 1 && row.dataset.showResult === 'true') {
                row.dataset.showResult = 'false';
                if (data.taskStatus === 2 || data.taskStatus === 3) showEvaluationResult(data);
            }
        } catch (err) {
            // A temporary connection failure leaves the server job running.
        } finally {
            row.dataset.polling = 'false';
        }
    }

    async function refreshRunningTasks() {
        const rows = document.querySelectorAll('tr[data-task-status="1"]');
        await Promise.all(Array.from(rows, refreshTask));
        window.setTimeout(refreshRunningTasks, 3000);
    }
    refreshRunningTasks();

    function showEvaluationResult(data) {
        const ctx = '${pageContext.request.contextPath}';
        const tipBox = document.getElementById('resultTip');
        const reportBtn = document.getElementById('viewReportBtn');

        if (data.type === 'success') {
            tipBox.className = 'alert alert-success';
        } else if (data.type === 'warn') {
            tipBox.className = 'alert alert-warning';
        } else {
            tipBox.className = 'alert alert-danger';
        }
        tipBox.innerText = data.msg;

        if (data.success && data.reportUrl) {
            reportBtn.style.display = 'inline-block';
            reportBtn.href = ctx + data.reportUrl;
        } else {
            reportBtn.style.display = 'none';
        }
        evalModal.show();
    }
</script>
<script src="${pageContext.request.contextPath}/assets/name-query.js?v=exact-1"></script>
</body>
</html>
