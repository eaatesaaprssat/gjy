"""Append implementation notes while preserving the existing Word document."""
import sys
from pathlib import Path
from docx import Document
from docx.shared import Pt, RGBColor

source, output = map(Path, sys.argv[1:3])
document = Document(source)
document.add_page_break()
document.add_heading('身份访问控制与密钥生命周期检测实现', 1)
document.add_paragraph('本次扩展面向清单 3.4、3.5、6.3、6.4。Java、Python、C/C++ 分析器均在输出前调用 security-flow/governance.py，形成统一 findings，沿原测评报告和风险告警链路展示。系统支持离线证据检查；四项整体覆盖程度为部分实现。')
sections = [
('访问权限基线与入口登记', [
'在待测项目 ZIP 根目录放置 security-assessment.json。schemaVersion 为数字 1。entries 每项指定 language（java、python 或 cpp）、method（CPG 中 caller 的精确全名）、allowedRoles、configuredRoles、sensitiveApi 和 guards。示例位于 security-flow/security-assessment.example.json。',
'allowedRoles 表示经业务确认的允许角色，configuredRoles 表示从实际部署或源码配置中人工提取的角色。系统检查越出基线、空允许角色和通配角色。当前版本不自动解析 Spring 注解、Django 装饰器或 C++ 自研权限框架的完整授权语义。输入记录的准确性属于测评前提。']),
('控制流路径检查', [
'共享 Joern 查询导出方法 fullName 和 cfgEntries。真实入口取自 method.cfgFirst，避免通过自行指定中途节点掩盖绕过路径。对登记方法中的敏感调用，先确认入口可达，再从 CFG 删除已认可的授权检查节点；若敏感调用仍可达，产生 GOV-AC-BYPASS。',
'guards 的 api 为正则表达式，trusted 必须为 true，semantics 必须为 throwsOnDenied，表示经评审确认会在拒绝时抛出异常。布尔验证结果可能被忽略，因此不接受仅调用一次布尔检查作为通过依据。框架拦截、跨方法授权和网关策略尚未联合建模。',
'缺少方法、缺少 CFG、未登记入口和敏感操作无覆盖证明分别产生未证明结果。当前 CPG 仍受各语言 import/include 门控限制。入口角色与配置的比较来自导入元数据，不能据此宣称运行权限已经得到独立验证。']),
('密钥台账与操作证据', [
'keys 每项填写 id、owner、createdAt、rotationDays、backupRequired。events 每项填写 keyId、action、at、actor、evidenceRef。按操作补充 version、purpose、encrypted、success。禁止填写真实密钥值；台账只需要资产标识和元数据。所有时间使用带时区的 ISO8601。',
'支持动作 generate、import、use、rotate、backup、restoreTest、disable、archive、destroy。状态依次为 UNSEEN、ACTIVE、DISABLED、ARCHIVED、DESTROYED。生成或导入建立初始版本；轮换要求当前启用且版本变化；停用后允许归档或销毁。异常转换产生风险，不强行修正状态。',
'检测超过轮换周期、旧版本继续加密、停用或销毁后使用、备份没有加密标记、没有成功恢复测试、缺少责任人、操作者或证据引用，以及未知密钥事件。密钥 ID 重复、未知动作、未来时间或无时区时间作为无效证据处理。轮换周期由项目基线指定。']),
('三语言接入与结果解释', [
'Java 在 java-analyzer/analyzer.py 的 _write 接入；C/C++ 在 c-cpp-analyzer/analyzer.py 的 _write 接入；Python 在最终输出与库过滤跳过输出处接入。没有匹配密码库时仍可检查导入的台账；Joern 原失败状态不会因台账检查完成而改为成功。',
'governance.inventory 输出密钥状态与满足基线的授权记录。GOV-AC 前缀风险映射到现有身份鉴别类别，GOV-KM 前缀沿现有密钥管理类别输出。没有 security-assessment.json 时在 governance.coverageGaps 记录权限基线和密钥证据缺失，表示未证明，不计为源码漏洞。报告同时说明扩展检查的证据要求。',
'使用步骤：复制示例至待测源码根目录并改名，填入精确方法名、角色和审计元数据，连同源码上传 ZIP，执行原测评任务，在报告中搜索 GOV-AC 或 GOV-KM。所有正则只作为匹配规则，不执行上传内容。']),
('回归验证与覆盖边界', [
'新增 test_governance.py 以 Java、Python、C/C++ 标签分别验证授权支配、分支绕过、布尔检查不被认可，验证旧版本加密、未加密备份、销毁后使用、轮换超期、证据缺失与格式错误。共享安全流与 Java staging 回归已通过。',
'本实现没有实时 KMS/HSM 连接器，也不验证导入审计记录的签名、真实性或完整性。备份 encrypted 标记属于提交证据，不能单独证明实际备份内容受到保护。销毁状态表示审计事件关联结果，不能证明硬件介质已被物理清除。',
'当前实现检查同方法调用路径。完整 RBAC/ABAC 推理、自动框架配置提取、跨入口调用图与外部网关联合验证、托管密钥设备状态采集仍为后续工作。报告应保留部分实现与未证明表述。'])]
for title, paragraphs in sections:
    document.add_heading(title, 2)
    for text in paragraphs:
        paragraph = document.add_paragraph(text)
        paragraph.paragraph_format.space_after = Pt(7)
        for run in paragraph.runs:
            run.font.size = Pt(11)
            run.font.color.rgb = RGBColor(0, 0, 0)
document.save(output)
print(output)
