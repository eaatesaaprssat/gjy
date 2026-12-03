<%@ page contentType="text/html;charset=UTF-8" language="java" %>
<%@ taglib prefix="c" uri="http://java.sun.com/jsp/jstl/core" %>
<%@ taglib prefix="fmt" uri="http://java.sun.com/jsp/jstl/fmt" %>
<!doctype html><html lang="zh-CN"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>用户详情 · 系统管理员</title>
<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet"><link href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.10.0/font/bootstrap-icons.css" rel="stylesheet"><link href="${pageContext.request.contextPath}/assets/app-layout.css" rel="stylesheet"><link href="${pageContext.request.contextPath}/assets/admin.css" rel="stylesheet">
</head><body><%@ include file="shared/header.jspf" %><div class="app-shell"><div class="app-layout"><%@ include file="shared/adminSidebar.jspf" %><main class="app-main">
<div class="admin-heading"><div><h1><c:out value="${selectedUser.real_name}"/></h1><p>账户资料与已保存的业务数据</p></div><a href="${pageContext.request.contextPath}/admin/users" class="btn btn-outline-primary">返回用户列表</a></div>
<c:if test="${not empty statusNotice}"><div class="alert alert-info" role="status"><c:out value="${statusNotice}"/></div></c:if>
<section class="admin-panel"><h2>账户信息</h2><dl class="admin-meta">
<div><dt>用户名</dt><dd><c:out value="${selectedUser.username}"/></dd></div><div><dt>角色</dt><dd>${selectedUser.role_type == 1 ? '系统管理员' : '业务负责人'}</dd></div><div><dt>账户状态</dt><dd><span class="${selectedUser.status == 1 ? 'text-success' : 'text-secondary'}">${selectedUser.status == 1 ? '启用' : '禁用'}</span>
<form class="d-inline ms-2" method="post" action="${pageContext.request.contextPath}/admin/users/status" onsubmit="return confirmAccountStatus(this)" data-disable="${selectedUser.status == 1}">
<input type="hidden" name="_token" value="${accountCsrf}"><input type="hidden" name="id" value="${selectedUser.id}"><input type="hidden" name="status" value="${selectedUser.status == 1 ? 0 : 1}"><input type="hidden" name="previousStatus" value="${selectedUser.status}">
<button type="submit" class="btn btn-sm ${selectedUser.status == 1 ? 'btn-outline-danger' : 'btn-outline-primary'} text-nowrap">${selectedUser.status == 1 ? '禁用账户' : '启用账户'}</button></form></dd></div><div><dt>注册时间</dt><dd><fmt:formatDate value="${selectedUser.create_time}" pattern="yyyy-MM-dd HH:mm"/></dd></div><div><dt>最近登录</dt><dd><c:choose><c:when test="${selectedUser.last_login != null}"><fmt:formatDate value="${selectedUser.last_login}" pattern="yyyy-MM-dd HH:mm"/></c:when><c:otherwise>尚未登录</c:otherwise></c:choose></dd></div><div><dt>联系电话</dt><dd><c:out value="${selectedUser.phone}" default="—"/></dd></div><div><dt>邮箱</dt><dd><c:out value="${selectedUser.email}" default="—"/></dd></div></dl></section>
<section class="admin-panel"><div class="admin-toolbar"><h2>业务系统与配置文件</h2></div><div class="table-responsive"><table class="table table-hover"><thead><tr><th>序号</th><th>系统名称</th><th>类型</th><th>文件夹</th><th>文件数</th><th>添加时间</th></tr></thead><tbody>
<c:forEach items="${systems}" var="s" varStatus="row"><tr><td>${row.count}</td><td><c:out value="${s.system_name}"/><c:if test="${s.is_demo == 1}"><span class="admin-tag ms-2">演示</span></c:if></td><td>${s.system_type == 1 ? '业务系统' : (s.system_type == 2 ? '配置文件' : '历史记录')}</td><td aria-label="文件夹已隐藏">******</td><td aria-label="文件数已隐藏">******</td><td class="text-nowrap"><fmt:formatDate value="${s.create_time}" pattern="yyyy-MM-dd HH:mm"/></td></tr></c:forEach><c:if test="${empty systems}"><tr><td colspan="6" class="text-center text-secondary py-4">此账户尚未添加业务系统</td></tr></c:if></tbody></table></div></section>
<section class="admin-panel"><div class="admin-toolbar"><h2>测评任务</h2></div><div class="table-responsive"><table class="table"><thead><tr><th>序号</th><th>所属系统</th><th>任务名称</th><th>状态</th><th>创建时间</th></tr></thead><tbody>
<c:forEach items="${tasks}" var="t" varStatus="row"><tr><td>${row.count}</td><td><c:out value="${t.system_name}"/></td><td aria-label="任务名称已隐藏">******</td><td aria-label="任务状态已隐藏">******</td><td class="text-nowrap"><fmt:formatDate value="${t.create_time}" pattern="yyyy-MM-dd HH:mm"/></td></tr></c:forEach><c:if test="${empty tasks}"><tr><td colspan="5" class="text-center text-secondary py-4">此账户尚未创建测评任务</td></tr></c:if></tbody></table></div></section>
</main></div></div>
<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/js/bootstrap.bundle.min.js"></script>
<%@ include file="shared/confirmation.jspf" %>
<script>
function confirmAccountStatus(form) {
    const disable = form.dataset.disable === 'true';
    showActionConfirmation({
        title: disable ? '禁用账户' : '启用账户',
        message: disable ? '禁用后，该账户将无法登录，已登录用户再次访问时将退出。确定禁用此账户吗？' : '启用后，该账户可以恢复登录。确定启用此账户吗？',
        confirmLabel: disable ? '确定禁用' : '确定启用', danger: disable
    }).then(function(confirmed) {
        if (confirmed) { form.querySelector('button').disabled = true; HTMLFormElement.prototype.submit.call(form); }
    });
    return false;
}
</script></body></html>
