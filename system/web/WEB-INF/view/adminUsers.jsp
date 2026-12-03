<%@ page contentType="text/html;charset=UTF-8" language="java" %>
<%@ taglib prefix="c" uri="http://java.sun.com/jsp/jstl/core" %>
<%@ taglib prefix="fmt" uri="http://java.sun.com/jsp/jstl/fmt" %>
<!doctype html><html lang="zh-CN"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>用户管理 · 系统管理员</title>
<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet"><link href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.10.0/font/bootstrap-icons.css" rel="stylesheet">
<link href="${pageContext.request.contextPath}/assets/app-layout.css" rel="stylesheet"><link href="${pageContext.request.contextPath}/assets/admin.css" rel="stylesheet">
</head><body><%@ include file="shared/header.jspf" %><div class="app-shell"><div class="app-layout"><%@ include file="shared/adminSidebar.jspf" %>
<main class="app-main"><div class="admin-heading"><div><h1>用户管理</h1><p>查看注册账户及业务负责人名下的系统与测评任务。</p></div><span class="admin-tag admin-role">系统管理员</span></div>
<div class="admin-cards"><div class="admin-card"><span>注册账户</span><strong>${summary.total}</strong></div><div class="admin-card"><span>业务负责人</span><strong>${summary.business}</strong></div><div class="admin-card"><span>启用账户</span><strong>${summary.enabled}</strong></div></div>
<section class="admin-panel"><div class="admin-toolbar"><h2>注册用户</h2><form class="admin-search" method="get"><label for="userSearch" class="visually-hidden">搜索用户名或姓名</label><input id="userSearch" name="q" value="<c:out value='${q}'/>" class="form-control" placeholder="搜索用户名或姓名" maxlength="100"><button class="btn btn-primary text-nowrap">搜索</button><c:if test="${not empty q}"><a href="${pageContext.request.contextPath}/admin/users" class="btn btn-outline-primary text-nowrap"><i class="bi bi-arrow-left me-1" aria-hidden="true"></i>返回全部</a></c:if></form></div>
<c:forEach items="${groups}" var="group">
<c:set var="business" value="${group.key eq '业务负责人'}"/>
<h3 class="h6 fw-bold mt-4 mb-2"><c:out value="${group.key}"/></h3>
<div class="table-responsive"><table class="table table-hover align-middle"><thead><tr><th>序号</th><th>用户</th><th>联系方式</th><th>注册时间</th><c:if test="${business}"><th>业务系统</th><th>测评任务</th><th>操作</th></c:if></tr></thead><tbody>
<c:forEach items="${group.value}" var="u" varStatus="row"><tr><td>${row.count}</td><td><div class="account-person"><span class="account-avatar"><i class="bi bi-person"></i></span><div><c:out value="${u.real_name}"/><small><c:out value="${u.username}"/></small></div></div></td><td><c:out value="${u.phone}" default="—"/><div class="text-secondary small"><c:out value="${u.email}"/></div></td><td class="text-nowrap"><fmt:formatDate value="${u.create_time}" pattern="yyyy-MM-dd HH:mm"/></td><c:if test="${business}"><td>${u.systems}</td><td>${u.tasks}</td><td><a class="btn btn-sm btn-outline-primary text-nowrap" href="${pageContext.request.contextPath}/admin/users/detail?id=${u.id}">查看详情 <i class="bi bi-chevron-right"></i></a></td></c:if></tr></c:forEach>
</tbody></table></div></c:forEach>
<c:if test="${empty groups}"><p class="text-center text-secondary py-5">未找到符合条件的用户</p></c:if></section>
</main></div></div></body></html>
