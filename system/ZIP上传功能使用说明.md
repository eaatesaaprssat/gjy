# ZIP文件上传功能使用说明

## 功能概述

系统现已支持**ZIP压缩包上传**功能，大幅简化大型代码文件夹的上传流程。

## 主要特性

### 1. 灵活的上传方式
- ✅ **文件夹上传**：直接上传源码文件夹（原有功能）
- ✅ **ZIP压缩包上传**：上传ZIP文件，系统自动解压（新增功能）
- ✅ **智能识别**：系统自动识别上传的是文件夹还是ZIP文件

### 2. 自动处理流程
当您上传ZIP压缩包时，系统会自动执行以下操作：

1. **临时保存**：将ZIP文件保存到临时位置
2. **安全解压**：自动解压到配置的目录（默认：`C:\Users\郭俊义\Desktop\数据安全与密码应用安全测评系统\静态模块调研\test_code`）
3. **文件统计**：统计解压后的文件数量
4. **路径记录**：在数据库中记录相对路径
5. **清理临时文件**：删除临时ZIP文件，保持磁盘整洁

### 3. 数据库存储
- **相对路径存储**：`biz_system.code` 字段存储相对路径（如 `1234567890_extracted`）
- **原始文件夹名**：`biz_system.folder_name` 字段存储ZIP内的原始文件夹名
- **文件数量**：`biz_system.file_count` 字段记录文件总数
- **接入状态**：上传成功后自动标记为"已接入"

## 使用方法

### 业务系统管理页面

#### 方式一：新增业务系统
1. 点击"新增业务系统"按钮
2. 填写系统基本信息（系统名称、类型、合规等级）
3. 在"测评代码文件夹"区域：
   - **上传文件夹**：直接拖拽或点击选择文件夹
   - **上传ZIP**：点击"改为上传ZIP压缩包"按钮，然后选择ZIP文件
4. 点击"提交新增"

#### 方式二：编辑现有系统
1. 点击业务系统列表中的"编辑"按钮
2. 在"重新上传代码文件夹"区域：
   - **上传文件夹**：直接拖拽或点击选择文件夹
   - **上传ZIP**：点击"改为上传ZIP压缩包"按钮，然后选择ZIP文件
3. 点击"保存修改"
4. 注意：上传新文件会自动删除旧文件夹

### 智能拖拽功能
系统支持智能识别拖拽内容：
- 拖入**文件夹**：自动识别并上传文件夹中的所有文件
- 拖入**ZIP文件**：自动识别为ZIP压缩包，切换到ZIP模式

## 测评流程

### 1. 上传代码
- 在业务系统管理中上传源码文件夹或ZIP压缩包
- 确认接入状态显示为"已接入"

### 2. 创建测评任务
- 进入"测评任务管理"页面
- 创建新的测评任务，选择已接入的业务系统

### 3. 执行测评
- 点击"测评"按钮
- 系统调用 `crypto-analyzer` jar包分析代码
- 分析过程：
  - 读取上传的源码目录
  - 执行密码算法分析
  - 生成测评报告
  - 保存风险告警到数据库

### 4. 查看报告
- 测评完成后，前往"测评报告"模块
- 查看详细的测评报告（Markdown格式）
- 报告包含：
  - 测评基本信息
  - 测评结论（合规/存在风险）
  - 风险分布统计
  - 详细风险清单
  - JAR包生成的完整分析报告

### 5. 处置告警
- 前往"风险告警处置"模块
- 查看检测出的安全隐患
- 标记处置状态

## 技术实现

### 核心类说明

#### 1. ZipFileUtil（ZIP处理工具类）
```java
// 解压ZIP文件
String rootFolder = ZipFileUtil.unzipFile(zipPath, targetDir);

// 统计文件数量
int fileCount = ZipFileUtil.countFiles(directory);

// 检查是否为ZIP文件
boolean isZip = ZipFileUtil.isZipFile(filename);
```

#### 2. BizSystemService（业务逻辑）
- 自动检测上传类型（文件夹 vs ZIP）
- 处理ZIP解压流程
- 管理临时文件
- 更新数据库记录

#### 3. CryptoAnalyzerService（regex-analyzer补充服务）
- 调用 regex-analyzer JAR 执行多语言正则兜底：`PipelineResult result = pipeline.run(codePath);`
- 生成 Markdown 补充报告
- 提取风险告警信息并统一标记为低危
- 保存到数据库

### 数据库表结构

#### biz_system（业务系统表）
| 字段 | 类型 | 说明 |
|------|------|------|
| id | INT | 主键 |
| system_name | VARCHAR | 系统名称 |
| code | VARCHAR | 源码相对路径（如：`1234567890_extracted`） |
| folder_name | VARCHAR | 原始文件夹名称 |
| file_count | INT | 文件数量 |
| access_status | INT | 接入状态（0未接入/1已接入） |

#### eval_report_record（测评报告表）
| 字段 | 类型 | 说明 |
|------|------|------|
| id | INT | 主键 |
| task_id | INT | 关联测评任务ID |
| report_content | TEXT | JAR包生成的Markdown报告 |
| conclusion | VARCHAR | 测评结论（合规/存在风险） |
| risk_count | INT | 风险总数 |

## 配置说明

### 存储路径配置
默认存储路径在 `UploadStorageUtil.java` 中配置：
```java
private static final Path BASE_DIR = Paths.get(
    System.getProperty("upload.base.dir", 
    "C:\\Users\\郭俊义\\Desktop\\数据安全与密码应用安全测评系统\\7.1静态模块调研\\test_code\\load_code")
);
```

可通过JVM参数覆盖：
```bash
-Dupload.base.dir=/custom/upload/path
```

### JAR包配置
`crypto-analyzer` jar包配置在 `pom.xml` 中：
```xml
<dependency>
    <groupId>com.cryptoanalyzer</groupId>
    <artifactId>crypto-analyzer</artifactId>
    <version>1.0.0-SNAPSHOT</version>
    <scope>system</scope>
    <systemPath>${project.basedir}/lib/crypto-analyzer-1.0.0-SNAPSHOT-jar-with-dependencies.jar</systemPath>
</dependency>
```

## 安全特性

### 1. 路径安全
- 防止ZIP路径遍历攻击（过滤 `..` 路径）
- 自动标准化路径分隔符（支持Windows和Linux）

### 2. 文件管理
- 临时文件自动清理
- 编辑时自动删除旧文件夹，避免磁盘空间浪费

### 3. 异常处理
- ZIP解压失败时回滚操作
- 详细的错误日志记录
- 用户友好的错误提示

## 常见问题

### Q1: ZIP文件必须包含什么结构？
A: ZIP文件应包含源码文件夹，系统会自动识别根文件夹名称。支持的结构：
- `project.zip` → 包含 `project/` 文件夹
- `code.zip` → 包含多个源码文件

### Q2: 支持的ZIP文件大小限制？
A: 取决于服务器配置，建议在Spring MVC中配置：
```xml
<bean class="org.springframework.web.multipart.support.StandardServletMultipartResolver">
    <property name="maxUploadSize" value="104857600"/> <!-- 100MB -->
</bean>
```

### Q3: 如何修改存储路径？
A: 两种方式：
1. 修改 `UploadStorageUtil.java` 中的 `BASE_DIR` 常量
2. 启动时添加JVM参数：`-Dupload.base.dir=/new/path`

### Q4: 测评报告在哪里查看？
A: 
- 在线查看：进入"测评报告"模块 → 点击"查看报告"
- 打印/导出：在报告详情页点击"打印报告"按钮

## 日志说明

系统使用SLF4J记录关键操作：
```
INFO: 检测到ZIP文件上传：project.zip
INFO: ZIP文件已保存到临时路径：...
INFO: 开始解压ZIP文件：...
INFO: ZIP解压完成，共解压50个文件，根文件夹：project
INFO: 临时ZIP文件已删除
INFO: 调用 crypto-analyzer 分析目录：...
INFO: 任务123测评执行完毕，报告已入库
```

## 更新日志

### v1.0 - 2026-07-11
- ✅ 新增ZIP压缩包上传功能
- ✅ 自动解压到指定目录
- ✅ 智能识别上传类型
- ✅ 临时文件自动清理
- ✅ 防止路径遍历攻击
- ✅ 完善测评流程和报告生成

---

**技术支持**：如有问题，请查看系统日志或联系开发团队。
