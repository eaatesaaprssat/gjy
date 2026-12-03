<%@ page contentType="text/html;charset=UTF-8" language="java" %>
<%@ taglib prefix="c" uri="http://java.sun.com/jsp/jstl/core" %>
<%@ taglib prefix="fmt" uri="http://java.sun.com/jsp/jstl/fmt" %>
<!doctype html>
<html lang="zh-CN"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>个人设置 · 数据安全与密码应用安全自动化测评系统</title>
<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
<link href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.10.0/font/bootstrap-icons.css" rel="stylesheet">
<link href="${pageContext.request.contextPath}/assets/app-layout.css" rel="stylesheet">
<link href="${pageContext.request.contextPath}/assets/admin.css" rel="stylesheet">
<link href="${pageContext.request.contextPath}/assets/account-settings.css?v=<%= application.getResource("/assets/account-settings.css").openConnection().getLastModified() %>" rel="stylesheet">
</head><body>
<%@ include file="shared/header.jspf" %>
<div class="app-shell"><div class="app-layout">
<c:choose><c:when test="${account.roleType == 1}"><%@ include file="shared/adminSidebar.jspf" %></c:when><c:otherwise><%@ include file="shared/sidebar.jspf" %></c:otherwise></c:choose>
<main class="app-main">
    <div class="admin-heading"><div><h1>${account.roleType == 1 ? '个人设置' : '系统管理'}</h1><p>管理个人资料与登录密码</p></div></div>
    <c:if test="${not empty settingsNotice}"><div class="alert alert-success" role="status"><c:out value="${settingsNotice}"/></div></c:if>
    <c:if test="${not empty settingsError}"><div class="alert alert-danger" role="alert"><c:out value="${settingsError}"/></div></c:if>
    <section class="admin-panel settings-account">
        <div class="account-person"><span class="account-avatar"><i class="bi bi-person" aria-hidden="true"></i></span><div><strong><c:out value="${account.realName}"/></strong><small><c:out value="${account.username}"/></small></div></div>
        <span class="admin-tag admin-role">${account.roleType == 1 ? '系统管理员' : '业务负责人'}</span>
    </section>
    <div class="settings-grid">
        <section class="admin-panel settings-panel"><h2><i class="bi bi-person-vcard me-2" aria-hidden="true"></i>个人资料</h2>
            <form method="post" action="${pageContext.request.contextPath}${settingsPath}/profile" id="profileForm">
                <input type="hidden" name="_token" value="${accountCsrf}">
                <div class="mb-3"><label for="profileName" class="form-label">姓名</label><input id="profileName" name="realName" class="form-control" value="<c:out value='${account.realName}'/>" maxlength="30" autocomplete="name" placeholder="请填写您的姓名" ${account.roleType == 1 ? 'readonly' : ''} required></div>
                <div class="mb-3"><label for="profilePhone" class="form-label">联系电话</label><input id="profilePhone" name="phone" type="tel" class="form-control" value="<c:out value='${account.phone}'/>" maxlength="20" autocomplete="tel" placeholder="请填写联系电话"></div>
                <div class="mb-4"><label for="profileEmail" class="form-label">邮箱</label><input id="profileEmail" name="email" type="email" class="form-control" value="<c:out value='${account.email}'/>" maxlength="100" autocomplete="email" placeholder="请填写邮箱地址"></div>
                <button type="submit" class="btn btn-primary">保存资料</button>
            </form>
        </section>
        <section class="admin-panel settings-panel"><h2><i class="bi bi-shield-lock me-2" aria-hidden="true"></i>修改密码</h2>
            <form method="post" action="${pageContext.request.contextPath}${settingsPath}/password" id="passwordForm" data-login-url="${pageContext.request.contextPath}/login">
                <input type="hidden" name="_token" value="${accountCsrf}">
                <div class="mb-3"><label for="currentPassword" class="form-label">当前密码</label><input id="currentPassword" name="currentPassword" type="password" class="form-control" autocomplete="current-password" placeholder="请填写当前密码" required></div>
                <div class="mb-3"><label for="newPassword" class="form-label">新密码</label><input id="newPassword" name="newPassword" type="password" class="form-control" minlength="${account.roleType == 1 ? 10 : 9}" maxlength="128" autocomplete="new-password" placeholder="请输入新密码" data-password-policy="${account.roleType == 1 ? 'admin' : 'business'}" data-password-mask aria-describedby="passwordRequirement passwordPolicyFeedback" required><p id="passwordPolicyFeedback" class="password-match-feedback" role="status" aria-live="polite"></p></div>
                <div class="mb-4"><label for="confirmPassword" class="form-label">确认新密码</label><input id="confirmPassword" name="confirmPassword" type="password" class="form-control" minlength="${account.roleType == 1 ? 10 : 9}" maxlength="128" autocomplete="new-password" placeholder="请再次输入新密码" data-password-mask aria-describedby="passwordMatchFeedback" required><p id="passwordMatchFeedback" class="password-match-feedback" role="status" aria-live="polite"></p></div>
                <p id="passwordRequirement" class="settings-hint">${account.roleType == 1 ? '10 至 128 位，包含英文大写、小写字母、数字和特殊符号。' : '密码长度须大于 8 位，最多 128 位。'}</p>
                <button type="submit" class="btn btn-primary" id="changePasswordButton" disabled>修改密码</button>
            </form>
        </section>
    </div>
</main></div></div>
<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/js/bootstrap.bundle.min.js"></script>
<%@ include file="shared/confirmation.jspf" %>
<script src="${pageContext.request.contextPath}/assets/auth.js?v=<%= application.getResource("/assets/auth.js").openConnection().getLastModified() %>"></script>
</body></html>
