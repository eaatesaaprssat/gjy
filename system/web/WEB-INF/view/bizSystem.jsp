<%@ page contentType="text/html;charset=UTF-8" language="java" %>
<%@ taglib prefix="c" uri="http://java.sun.com/jsp/jstl/core" %>
<%@ taglib prefix="fmt" uri="http://java.sun.com/jsp/jstl/fmt" %>
<%@ taglib prefix="fn" uri="http://java.sun.com/jsp/jstl/functions" %>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>业务系统管理 - 数据安全与密码应用安全自动化测评系统</title>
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
        .upload-box {
            border: 2px dashed var(--primary-light);
            border-radius: 8px;
            padding:30px;
            text-align:center;
            color:var(--primary-main);
            transition:0.3s;
            cursor:pointer;
        }
        .upload-box:hover, .upload-box.active {
            background:var(--primary-bg);
            border-color:var(--primary-dark);
        }
        .table thead tr {
            background-color: var(--primary-bg);
        }
        .table th {
            color: var(--primary-dark);
            border: none;
        }
        .lang-badge {
            display: inline-block;
            font-size: 12px;
            padding: 2px 8px;
            border-radius: 999px;
            margin-right: 4px;
            background: var(--primary-bg);
            color: var(--primary-main);
            border: 1px solid var(--border-blue);
        }
    </style>
<link rel="stylesheet" href="${pageContext.request.contextPath}/assets/app-layout.css">
<link rel="stylesheet" href="${pageContext.request.contextPath}/assets/biz-system-guide.css">
<link rel="stylesheet" href="${pageContext.request.contextPath}/assets/file-alias-preview.css">
</head>
<body>
<c:set var="activeNav" value="bizSystem"/>
<!-- 顶部导航 -->
<%@ include file="shared/header.jspf" %>

<div class="app-shell">
    <div class="app-layout">
        <!-- 左侧侧边栏 -->
        <%@ include file="shared/sidebar.jspf" %>

        <!-- 主内容区 -->
        <div class="app-main">
            <div class="d-flex justify-content-between align-items-center mb-4">
                <h4 class="mb-0 text-dark">
                    <i class="bi bi-pc-display me-2" style="color: var(--primary-main);"></i>业务系统管理列表
                </h4>
                <div class="d-flex gap-3">
                    <button type="button" class="btn btn-outline-primary guide-trigger" data-bs-toggle="modal" data-bs-target="#usageGuideModal">
                        <i class="bi bi-question-circle me-1" aria-hidden="true"></i>使用说明
                    </button>
                    <a href="${pageContext.request.contextPath}/dashboard" class="btn btn-outline-primary">
                        <i class="bi bi-arrow-left me-1"></i>返回首页驾驶舱
                    </a>
                    <button class="btn btn-primary-blue text-white" data-bs-toggle="modal" data-bs-target="#addModal">
                        <i class="bi bi-plus-circle me-1"></i>新增业务系统
                    </button>
                </div>
            </div>

            <c:if test="${not empty appendError}"><div class="alert alert-danger"><c:out value="${appendError}"/></div></c:if>
            <c:if test="${msg != null}">
                <div class="alert alert-info"><c:out value="${msg}"/></div>
            </c:if>

            <div class="content-card p-4">
                <form id="nameQueryForm" method="get" action="${pageContext.request.contextPath}/bizSystem" class="d-flex justify-content-end gap-2 mb-3">
                    <input type="search" class="form-control" style="max-width:260px" name="systemName" placeholder="输入完整业务系统名称" value="<c:out value='${systemNameQuery}'/>" aria-label="业务系统名称">
                    <button class="btn btn-primary-blue text-white" type="submit">查询</button>
                    <a href="${pageContext.request.contextPath}/bizSystem" class="btn btn-outline-secondary" id="nameQueryReset">重置</a>
                </form>

                <div class="table-responsive">
                    <table id="nameQueryTable" data-name-column="2" class="table table-hover align-middle">
                        <thead>
                        <tr>
                            <th>序号</th>
                            <th>系统名称</th>
                            <th>系统类型</th>
                            <th>文件夹名称</th>
                            <th>识别内容</th>
                            <th>文件数</th>
                            <th>创建时间</th>
                            <th>操作</th>
                        </tr>
                        </thead>
                        <tbody>
                        <c:forEach items="${systemList}" var="sys" varStatus="rowStatus">
                            <tr>
                                <td>${rowStatus.count}</td>
                                <td data-query-name="<c:out value='${sys.systemName}'/>"><c:out value="${sys.systemName}"/><c:if test="${sys.demo}"><span class="badge bg-light text-secondary ms-2">演示</span></c:if></td>
                                <td>
                                    <c:choose>
                                        <c:when test="${sys.systemType == 1}">业务系统</c:when>
                                        <c:when test="${sys.systemType == 2}">配置文件</c:when>
                                        <c:otherwise>历史类型（请编辑重新选择）</c:otherwise>
                                    </c:choose>
                                </td>
                                <td>${sys.folderName != null ? sys.folderName : '-'}</td>
                                <td>
                                    <c:choose>
                                        <c:when test="${not empty sys.codeLanguages}">
                                            <c:forEach items="${fn:split(sys.codeLanguages, ',')}" var="lang">
                                                <span class="lang-badge">${lang}</span>
                                            </c:forEach>
                                        </c:when>
                                        <c:otherwise><span class="text-secondary">-</span></c:otherwise>
                                    </c:choose>
                                </td>
                                <td>${sys.fileCount != null ? sys.fileCount : 0}</td>
                                <td><fmt:formatDate value="${sys.createTime}" pattern="yyyy-MM-dd HH:mm"/></td>
                                <td>
                                    <button class="btn btn-sm btn-primary-blue text-white" data-id="${sys.id}" data-name="<c:out value='${sys.systemName}'/>" data-type="${sys.systemType}" data-access="${sys.accessStatus}" onclick="editData(Number(this.dataset.id),this.dataset.name,Number(this.dataset.type),Number(this.dataset.access))">编辑</button>
                                    <form class="d-inline" method="post" action="${pageContext.request.contextPath}/bizSystem/delete" onsubmit="return confirmSystemDeletion(this)"><input type="hidden" name="id" value="${sys.id}"><button type="submit" class="btn btn-sm btn-danger">删除</button></form>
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

<!-- 使用说明 -->
<div class="modal fade usage-guide" id="usageGuideModal" tabindex="-1" aria-labelledby="usageGuideTitle" aria-hidden="true">
    <div class="modal-dialog modal-xl modal-dialog-centered modal-dialog-scrollable">
        <div class="modal-content">
            <div class="modal-header">
                <div>
                    <h5 class="modal-title" id="usageGuideTitle">业务系统接入与使用说明</h5>
                    <p class="guide-subtitle mb-0">按上传内容选择系统类型，了解数据标识与后续检测方式。</p>
                </div>
                <button type="button" class="btn-close btn-close-white" data-bs-dismiss="modal" aria-label="关闭使用说明"></button>
            </div>
            <div class="modal-body">
                <div class="guide-types">
                    <section class="guide-type" aria-labelledby="guideCodeTitle">
                        <div class="guide-type-icon"><i class="bi bi-code-slash" aria-hidden="true"></i></div>
                        <h6 id="guideCodeTitle">业务系统</h6>
                        <p>上传 Java、Python、C/C++ 源码和数据库初始化 SQL。可单独上传 SQL 检查权限配置，也可随源码上传以核对后端授权。仅上传源码也会检查后端授权。系统自动从源码和 SQL 提取权限证据。</p>
                        <span class="guide-type-detail">支持单个文件、项目文件夹或 ZIP</span>
                    </section>
                    <section class="guide-type" aria-labelledby="guideConfigTitle">
                        <div class="guide-type-icon"><i class="bi bi-sliders" aria-hidden="true"></i></div>
                        <h6 id="guideConfigTitle">配置文件</h6>
                        <p>仅识别符合下方格式的 JSON 数据清单。上传文件夹或 ZIP 时，应包含唯一一份有效清单。</p>
                        <span class="guide-type-detail">支持上传配置 · 可预览数据标识符别名</span>
                    </section>
                </div>

                <section class="guide-section" aria-labelledby="guideFormatTitle">
                    <h6 class="guide-section-title" id="guideFormatTitle">数据清单怎么填写</h6>
                    <p class="guide-description">使用 UTF-8 编码的 JSON 文件，一项数据填写一个对象。核心数据和敏感数据使用同一格式。</p>
                    <div class="guide-config-layout">
                        <div class="guide-example">
                            <div class="guide-example-label">JSON 配置示例</div>
                            <pre><code>[
  {
    "name": "idCardNumber",
    "kind": "data",
    "aliases": ["certNo"]
  },
  {
    "name": "customer-records.csv",
    "kind": "file"
  },
  {
    "name": "customer_profile",
    "kind": "database"
  }
]</code></pre>
                        </div>
                        <dl class="guide-fields">
                            <div><dt><code>name</code><span>必填</span></dt><dd>按 <code>kind</code> 填写查找目标。变量填变量名，文件填文件名，数据库填库名或表名；多个目标分别填写。</dd></div>
                            <div><dt><code>kind</code><span>必填</span></dt><dd><code>data</code> 表示数据在代码变量中，例如 <code>idCardNumber</code>；<code>file</code> 表示数据在文件中，例如 <code>customer-records.csv</code>；<code>database</code> 表示数据在数据库中，填写库名（如 <code>customer_db</code>）或表名（如 <code>customer_profile</code>）。</dd></div>
                            <div><dt><code>aliases</code><span>可选</span></dt><dd>为 <code>data</code> 类型填写其他名称，例如 <code>certNo</code>。新增时选择“配置文件”并启用别名生成，可根据 <code>name</code> 自动生成不同命名风格的别名。</dd></div>
                        </dl>
                    </div>
                    <div class="guide-matching">
                        <i class="bi bi-search" aria-hidden="true"></i>
                        <div><h6>确定名称时精确查询，名称不确定时扩展别名</h6>
                            <p>对于 <code>data</code> 类型，如果已确定敏感数据在代码中的变量名，只需填写 <code>name</code>，无需填写 <code>aliases</code>，即可按该名称进行更精确的查询。</p>
                            <p>如果不确定变量的具体名称或写法，可以自定义 <code>aliases</code>，也可以使用 change-case 自动生成别名，扩大查询范围。例如，由 <code>idCardNumber</code> 生成 <code>IdCardNumber</code>、<code>id_card_number</code> 和 <code>ID_CARD_NUMBER</code> 等写法。</p>
                            <p>选择“配置文件”，系统名称填写对应业务系统的名称。上传 JSON 数据清单并启用“数据标识符别名生成”。系统仅对 <code>kind</code> 为 <code>data</code> 的条目，根据 <code>name</code> 的完整值生成别名，合并已有 <code>aliases</code> 并去重，可在新增窗口查看别名及生成后的配置 JSON。</p>
                            <p class="mb-0">提交后，同名业务系统的源码测评会自动使用这份清单。有多份同名配置时，使用最近新增且已接入的一份。没有同名配置时，可在源码根目录放置 data-catalog.json。</p>
                        </div>
                    </div>
                </section>

            </div>
            <div class="modal-footer">
                <button type="button" class="btn btn-primary-blue text-white px-4" data-bs-dismiss="modal">我知道了</button>
            </div>
        </div>
    </div>
</div>

<!-- 新增弹窗 -->
<div class="modal fade" id="addModal" tabindex="-1" aria-labelledby="addModalLabel" aria-hidden="true">
    <div class="modal-dialog modal-lg modal-dialog-scrollable">
        <div class="modal-content">
            <div class="modal-header" style="background:linear-gradient(90deg, var(--primary-dark), var(--primary-main));color:white">
                <h5 class="modal-title" id="addModalLabel">新增业务系统</h5>
                <button type="button" class="btn-close btn-close-white" data-bs-dismiss="modal" aria-label="Close"></button>
            </div>
            <div class="modal-body">
                <form action="${pageContext.request.contextPath}/bizSystem/add" method="post" enctype="multipart/form-data" id="addForm" data-file-limit="${addFileLimit}">
                    <div class="row mb-3">
                        <label class="col-md-2 col-form-label">系统名称</label>
                        <div class="col-md-10">
                            <input type="text" name="systemName" id="addName" class="form-control" required placeholder="输入业务系统名称">
                            <div id="addNameFeedback" class="invalid-feedback" aria-live="polite"></div>
                        </div>
                    </div>
                    <div class="row mb-3">
                        <label class="col-md-2 col-form-label">系统类型</label>
                        <div class="col-md-10">
                            <select name="systemType" id="addType" class="form-select" required>
                                <option value="">请选择类型</option>
                                <option value="1">业务系统</option>
                                <option value="2">配置文件</option>
                            </select>
                        </div>
                    </div>
                    <div class="row mb-3">
                        <label class="col-md-2 col-form-label">测评文件</label>
                        <div class="col-md-10">
                            <div class="upload-box" id="addUploadBox">
                                <i class="bi bi-folder fs-2"></i>
                                <p class="mb-0">点击或拖拽文件夹到此处上传</p>
                                <input type="file" name="codeFiles" id="addFileInput" webkitdirectory directory multiple hidden>
                                <input type="file" name="codeFiles" id="addZipInput" accept=".zip" hidden>
                                <span id="addFileName"></span>
                                <input type="file" name="codeFiles" id="addAssetInput" multiple hidden>
                            </div>
                            <small class="text-secondary">
                                <i class="bi bi-info-circle me-1"></i>
                                <span id="addTypeHint">业务系统识别 Java / C/C++ / Python / SQL；请选择系统类型查看文件范围。</span>
                                <br>
                                <span class="d-block">最多直接上传 ${addFileLimit} 个文件，超过请上传 ZIP 压缩包。单个文件上限 50MB，整次上传上限 200MB。</span>
                                支持<strong>文件夹</strong>或<strong>ZIP压缩包</strong>上传；两种类型均支持直接选择单个文件。ZIP自动解压，文件保存到本地test_code目录。
                                <br>
                                <button type="button" class="btn btn-link btn-sm p-0 mt-1" id="switchToZip">切换为上传ZIP压缩包</button>
                                <button type="button" class="btn btn-link btn-sm p-0 mt-1 ms-3" id="addSwitchFile" hidden>切换为上传配置文件</button>
                                <button type="button" class="btn btn-link btn-sm p-0 mt-1 ms-3" id="addSwitchFolder" hidden>切换为上传文件夹</button>
                            </small>
                        </div>
                    </div>
                    <section id="addAliasPanel" class="file-alias-panel" aria-labelledby="addAliasTitle" hidden>
                        <div class="file-alias-heading">
                            <div>
                                <h6 id="addAliasTitle"><i class="bi bi-arrow-repeat me-1" aria-hidden="true"></i>数据标识符别名生成</h6>
                                <p>系统名称填写对应业务系统的名称，源码测评会自动使用这份 JSON 清单。可为 kind 为 data 的条目生成别名。</p>
                            </div>
                            <button type="button" id="addAliasToggle" class="btn btn-sm btn-outline-primary" aria-pressed="false" aria-controls="addAliasResults">启用别名生成</button>
                        </div>
                        <p class="file-alias-notice">启用后将生成的别名随配置一起上传，供源码测评使用。</p>
                        <p id="addAliasStatus" class="file-alias-status mb-0" role="status" aria-live="polite">需要时点击“启用别名生成”，预览不同命名风格。</p>
                        <div id="addAliasResults" class="file-alias-results" aria-busy="false" hidden></div>
                    </section>
                    <div class="text-center mt-4">
                        <button type="submit" class="btn btn-primary-blue text-white px-5">提交新增</button>
                    </div>
                </form>
            </div>
        </div>
    </div>
</div>

<!-- 编辑弹窗 -->
<div class="modal fade" id="editModal" tabindex="-1" aria-labelledby="editModalLabel" aria-hidden="true">
    <div class="modal-dialog modal-lg">
        <div class="modal-content">
            <div class="modal-header" style="background:linear-gradient(90deg, var(--primary-dark), var(--primary-main));color:white">
                <h5 class="modal-title" id="editModalLabel">编辑业务系统</h5>
                <button type="button" class="btn-close btn-close-white" data-bs-dismiss="modal" aria-label="Close"></button>
            </div>
            <div class="modal-body">
                <form action="${pageContext.request.contextPath}/bizSystem/update" method="post" enctype="multipart/form-data" id="editForm" data-file-limit="${editFileLimit}">
                    <input type="hidden" name="id" id="editId">
                    <input type="hidden" name="oldAccessStatus" id="editOldAccess">
                    <div class="row mb-3">
                        <label class="col-md-2 col-form-label">系统名称</label>
                        <div class="col-md-10">
                            <input type="text" name="systemName" id="editName" class="form-control" required>
                            <div id="editNameFeedback" class="invalid-feedback" aria-live="polite"></div>
                        </div>
                    </div>
                    <div class="row mb-3">
                        <label class="col-md-2 col-form-label">系统类型</label>
                        <div class="col-md-10">
                            <select name="systemType" id="editType" class="form-select" required>
                                <option value="">请选择类型</option>
                                <option value="1">业务系统</option>
                                <option value="2">配置文件</option>
                            </select>
                        </div>
                    </div>
                    <div class="row mb-3">
                        <label class="col-md-2 col-form-label">新增测评文件</label>
                        <div class="col-md-10">
                            <div class="upload-box" id="editUploadBox">
                                <i class="bi bi-folder fs-2"></i>
                                <p class="mb-0">点击/拖拽文件夹覆盖原有代码</p>
                                <input type="file" name="codeFiles" id="editFileInput" webkitdirectory directory multiple hidden>
                                <input type="file" name="codeFiles" id="editZipInput" accept=".zip" hidden>
                                <span id="editFileName"></span>
                                <input type="file" name="codeFiles" id="editAssetInput" multiple hidden>
                            </div>
                            <small class="text-secondary">
                                <i class="bi bi-info-circle me-1"></i>
                                <span id="editTypeHint">根据系统类型识别测评文件；不上传则保留原文件。</span>
                                <br>
                                <span class="d-block">最多直接上传 ${editFileLimit} 个文件，超过请上传 ZIP 压缩包。单个文件上限 50MB，整次上传上限 200MB。</span>
                                支持<strong>文件夹</strong>或<strong>ZIP压缩包</strong>；两种类型均支持直接选择单个文件。ZIP将自动解压。
                                <br>
                                <button type="button" class="btn btn-link btn-sm p-0 mt-1" id="switchToZipEdit">切换为上传ZIP压缩包</button>
                                <button type="button" class="btn btn-link btn-sm p-0 mt-1 ms-3" id="editSwitchFile" hidden>切换为上传配置文件</button>
                                <button type="button" class="btn btn-link btn-sm p-0 mt-1 ms-3" id="editSwitchFolder" hidden>切换为上传文件夹</button>
                            </small>
                        </div>
                    </div>
                    <div class="text-center mt-4">
                        <button type="submit" class="btn btn-primary-blue text-white px-5">保存修改</button>
                    </div>
                </form>
            </div>
        </div>
    </div>
</div>

<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/js/bootstrap.bundle.min.js"></script>
<%@ include file="shared/confirmation.jspf" %>
<script>
    function confirmSystemDeletion(form) {
        showActionConfirmation({
            title: '删除业务系统',
            message: '删除该系统将同时删除其关联的测评任务、告警、报告及上传文件。确定删除吗？',
            confirmLabel: '确定删除',
            danger: true
        }).then(function(confirmed) {
            if (confirmed) {
                form.querySelector('button[type="submit"]').disabled = true;
                HTMLFormElement.prototype.submit.call(form);
            }
        });
        return false;
    }
</script>
<script src="${pageContext.request.contextPath}/assets/biz-system-upload.js"></script>
<script type="module" src="${pageContext.request.contextPath}/assets/file-alias-preview.js"></script>
<script src="${pageContext.request.contextPath}/assets/name-query.js?v=exact-1"></script>
</body>
</html>
