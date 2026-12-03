# CrySL 扩展安全流语义

## 两类生命周期：2026 年 12 月扩展

两类状态机分别回答不同问题，不以密码运算结束代替密钥管理完成。

1. 密码 API 上下文：创建 → 初始化 → Update → Final → 释放。由 Java 原生
   `.crysl`、Python `.protocol.json`、C/C++ `.ccrysl` 的事件、顺序和谓词约束执行。
   各库允许的复用、重置、直接终结或中止释放按各自规则处理，不能统一强制每次都走 Update。
2. 密钥管理对象：关联生成/导入、使用、轮转、备份、恢复、销毁的 API 证据。
   `key_lifecycle.py` 解释三语言 `rules/data_protection/*key_lifecycle.flow.json`，
   使用同一 Joern CPG 的对象身份、赋值来源、CFG 与调用图，不新增逐行正则扫描器。
   API 名称匹配中的正则只用于选择 CPG 调用事件，与扫描原始源码的正则补丁不同。

### 密钥事件与状态

`KEY_EVENTS` 指定 API、密钥参数/返回值、客户端/会话和输出句柄。
`LIFECYCLE.required` 指定该管理模型需要的阶段，`requiresState` 指定事件前置状态。
阶段是累积证据，物理状态单独维护。因此备份可以先于轮转，恢复后仍要重新安排退役。

- `GENERATE_REQUESTED`、`IMPORT_REQUESTED`：关联生成/导入结果，进入 `ACTIVE`。
- `USE`：使用同一密钥，不是仅凭当前函数存在加密调用就关联。
- `ROTATE_REQUESTED`：轮转调用；`ROTATION_CONFIGURED`：自动轮转配置。
  关闭自动轮转会撤销仅依赖该配置取得的轮转证据。
- `BACKUP_EXPORTED`：只导出字节。与写出 API 关联成为 `BACKUP_PERSISTED` 才算本地备份阶段。
  KeyStore 放入条目也是中间状态，需继续观察该容器的 `store`。
  Azure 受保护备份、PKCS#11 Wrap 和 OpenSSL PEM 写出分别按对应配置记录备份请求。
- `RESTORE_REQUESTED`：输入必须能追溯到同一密钥的备份；无法关联的外部备份不替已知密钥补阶段。
- `PENDING_DELETION`、`SOFT_DELETED`、`PURGE_REQUESTED`、`DESTROY_REQUESTED` 分别保留原有含义。
  软删除不算最终销毁阶段，取消删除会撤销删除安排，恢复/重新启用后需重新检查退役。
- `RELEASED`、`CLEAR_REQUESTED`：内存释放与清零调用，保留证据但不自动认定设备密钥及全部副本已销毁。

状态到达“已请求销毁”表示源码存在请求，不能证明库返回成功，更不能证明物理介质清除完成。

### 当前适配的常见 API

- Java：JCA `KeyGenerator`、`KeyPairGenerator`、`KeyFactory`、`SecretKeySpec`，
  `Cipher/Mac/Signature/KeyAgreement` 使用，`KeyStore.setKeyEntry/store`，`destroy`；
  AWS SDK v2 `KmsClient` 的生成、导入、加解密/签名、轮转、启停、安排/取消删除；
  Azure `KeyClient` 和 `CryptographyClient` 的命名密钥、受保护备份、恢复、轮转、软删除、清除。
- Python：PyCryptodome RSA/ECC、cryptography 私钥和 Fernet、作为密钥使用的安全随机字节；
  导出材料与写出、已知备份导入；boto3 KMS 和 Azure Key Vault 对应的管理/使用接口。
- C/C++：OpenSSL EVP/RSA 密钥生成、EVP/RSA 使用、PEM 备份恢复、释放/清零；
  PKCS#11 `C_GenerateKey/Pair`、`C_EncryptInit/DecryptInit/SignInit/VerifyInit`、
  `C_WrapKey/UnwrapKey/DestroyObject`；AWS C++ SDK 的请求对象 `SetKeyId` 与 KMS 调用。

OpenSSL、JCA 和 Python 本地密钥没有通用“RotateKey”API。生成另一把无关密钥不能直接算轮转，
PKCS#11 也没有标准 `C_RotateKey`。这些路径报告轮转证据缺口，需通过新旧密钥替换关系摘要或外部台账核验。
Java KeyStore 的任意文件 `load/getKey` 尚未与历史备份文件完整关联，不凭一次读取认定某把密钥已恢复。

密码上下文在已有规则基础上，新增 OpenSSL 3 EVP_MAC 和 EVP_DigestVerify 协议，
完善 HMAC 重初始化、reset 后 key/digest 谓词失效，以及 Python cryptography 的 AAD 必须先于数据、
Final 后禁止继续使用等顺序。Java 继续复用原生 CrySL 的 ORDER/REQUIRES/ENSURES。
OpenSSL 流式签名/验签 Final 的可复制上下文继续使用与一次性 Sign/Verify 区分建模，
重初始化时允许复用已绑定密钥，reset 则清除谓词。Provider 禁止上下文复制和 FINALISE flag 的细节尚未建模。

### 对象追踪与报告依据

密钥身份包含入口、客户端/会话与生成点或密钥 ID。处理可唯一解析的赋值别名、返回结果链、
KeyPair getter、SDK request builder、输出指针及备份材料来源。不同客户端或不同密钥的管理操作不能互相补足。
对唯一目标的直接包装函数生成返回密钥摘要和参数操作摘要，最多展开四层；
只有包装函数所有可见出口都经过该操作时才向调用者传播操作证据。

从生成/导入点沿 CFG 分别传播状态和阶段集合。只在一个分支执行轮转，另一分支仍缺轮转，
不能把所有分支调用简单取并集后判为完整。每个入口密钥汇总一条缺口告警，包含各阶段 API 和文件名:行号。
`protocolStats.keyLifecycleEvidence`（Python/C 嵌套在 `securityFlow`）记录：

- `events`、`exitStates`：可见事件与出口状态；
- `missingStages`：规则要求但可见路径未覆盖的阶段；
- `SOURCE_EVENTS_COMPLETE`：当前规则要求的源码 API 阶段齐全；
- `SOURCE_EVIDENCE_INCOMPLETE`：存在阶段证据缺口；
- `INVALID_USE_PATH`、`INVALID_TRANSITION`：停用后使用或违反前置状态；
- `EXTERNAL_KEY_REVIEW`：外部传入密钥，不虚构其生成历史；
- `externalResponsibilities`：执行结果、外部托管和副本管理等核验事项。

应用报告展示上述证据和中文结论，生命周期缺口保留为中风险复核项。它是基于项目生命周期基线的证据告警，
不等同于已证明的密码算法漏洞。源码阶段齐全也不直接判定实际管理合规。
本地密钥默认按完整管理链审查；临时会话密钥、不可备份密钥应按项目用途调整 `required`，
不应把“所有密钥每次都必须恢复”当成通用安全要求。

AWS 服务生成密钥由服务维护耐久性，源码规则要求生成、使用、轮转和删除安排，备份恢复作为托管核验事项。
导入 AWS 的密钥材料仍要求客户备份/恢复证据。

### 调研依据与限制

各 profile 的 `DOCUMENTATION` 保存官方依据，包括 AWS KMS 轮转/耐久性、Azure Key Vault，
OASIS PKCS#11、Oracle KeyStore/Destroyable、OpenSSL 和 cryptography 文档。
这些 API 的能力并不完全对称，不能给三个语言配置同一组虚构的管理接口。
实际云资源状态、异步任务完成、API 返回失败、备份加密/可恢复性、跨版本替换与全部副本销毁仍需运行及审计证据。
复杂动态调用、跨进程、持久化后重新启动的别名、完整字段敏感的跨方法密钥管理关联不在当前摘要保证范围内。
循环分析有状态数上限，截断时保守报告阶段未证明。

## 2026 年 11 月功能核验与 API 扩展

三语言 `object_storage.flow.json` 新增对象上传候选：Java AWS SDK S3Client/S3AsyncClient
putObject 与 RequestBody.fromBytes/fromString/fromInputStream；Python boto3 put_object、
upload_file、upload_fileobj；C++ Azure BlockBlobClient.Upload/UploadFrom。
规则仅报告客户端载荷机密性未证明，不声称云端一定明文存储。服务端加密、IAM 和桶策略需另行核验。

机密性检查不再接受 MAC、签名或普通摘要作为加密。PROTECTORS.ensures 必须匹配
SINKS.requires 中的保护类型。C 输出缓冲区 API 使用 inputArgumentIndex/outputArgumentIndex
指定 Joern 的真实参数索引（不含 receiver 的位置偏移）：EVP_EncryptUpdate 输入 4、输出 2；
crypto_secretbox_easy 输入 2、输出 1；libsodium AEAD encrypt 输入 3、输出 1。
只存在上下文指针数据流不视为载荷已加密。argumentIndex 是精确索引；旧 argument 保留原兼容语义。

认证规则登记 resultMustBeChecked 后，仅出现验证器调用将报告 RESULT-UNPROVEN，
尚未解析成功/失败分支时不认定身份已验证。证书有效期与读取证书不等于可信链验证。
Java 原生 CrySL 默认开启，可显式设置 crypto.sast.native.enabled=false 禁用。

项目相关回归测试保留于各 tests 目录；真实 Joern 验证脚本为
security-flow/tests/validate_governance_cpg.py，需要本地 Joern 路径。
文档与清单中“已实现”仅表示所列源码 API 范围有实现和测试，不证明所有框架与业务场景。

## 权限与密钥生命周期测评

业务系统任务自动运行 sql_access.py 和 backend_access.py，分别读取 SQL 初始化语句、后端授权声明与调用。角色冲突由数据库中的明确互斥记录推导，权限码按字面值与种子授权关联。governance.py 通过 Joern CFG 寻找同方法中有路径跳过的授权候选调用；上层授权、动态策略及真实密钥运行状态需复核。

该模块把 CrySL 的 `EVENTS / REQUIRES / ENSURES / CONSTRAINTS` 思想扩展到跨对象的数据流和身份流。

- `SOURCES`：产生 `sensitive(data)`；
- `PROTECTORS`：在 Joern DDG 可证明输入和输出关联时产生 `encrypted(data)`、`passwordHashed(data)` 等谓词；
- `SINKS`：数据库、文件、缓存、日志、HTTP、Socket、消息队列出口，要求相应保护谓词；
- `VERIFIERS`：密码、证书、JWT、OTP 等验证事件，产生 `identityVerified(subject)` 和强度值；
- `SUCCESS`：创建 Session、写入安全上下文或签发 Token，要求验证谓词和最低强度；
- `CONSTRAINTS`：检查 `http://`、`verify=false`、关闭证书校验、弱认证比较等直接违规。

引擎只使用规则选中的文件，并以 Joern 的 CALL、DDG、CFG 和调用图作为证据。DDG 无法证明保护链时，
结果标记为 `UNPROVEN` 或中等置信度，不把“未找到证据”伪装成确定事实。

## 执行链路

1. 每个源文件先解析 `import`、`from ... import` 或 `#include`。
2. 导入项只和规则的 `IMPORTS` 匹配。没有任何命中的文件不构建CPG；命中的文件也只执行命中的规则。
3. Joern导出调用、调用参数、CFG、调用图、DDG、标识符和字面量。
4. 数据规则沿DDG查找 `SOURCE -> PROTECTOR -> SINK`。有来源到出口但没有保护谓词时报告问题；没有完整DDG、但出口代码含敏感字段名时只给中等置信度候选。
5. 认证规则沿CFG和调用图确认 `VERIFIER -> SUCCESS`。缺少验证产生 `MISSING-VERIFIER`；强度或因素数不足产生 `WEAK-AUTH`。
6. `CONSTRAINTS`直接检查明文HTTP、关闭证书校验、JWT不验签、明文口令比较等确定性问题。

## 规则格式

每个 `*.flow.json` 是一个可独立筛选的SPEC：

- `ID / SPEC / CATEGORY / IMPORTS`：规则身份、逻辑SPEC、类别和导入门控；
- `EVENTS.SOURCES`：敏感数据来源；
- `EVENTS.PROTECTORS`：加密、口令哈希、MAC、签名或安全信道事件；
- `EVENTS.SINKS`：数据库、文件、日志、缓存、网络、消息队列等出口；
- `EVENTS.VERIFIERS`：口令、JWT签名、证书、OTP等身份验证事件，包含`factor`和`strength`；
- `EVENTS.SUCCESS`：Session、Token或安全上下文建立点，包含`minimumStrength`和`minimumFactors`；
- `CONSTRAINTS`：`FORBID_REGEX`、`REQUIRE_REGEX`或`REQUIRE_HTTPS`参数约束。

新增框架或业务封装时，优先扩展规则中的API正则；若业务要求MFA，把成功事件的
`minimumFactors`设为2，并在验证器中为口令、证书、OTP等配置不同`factor`。

## 输出解释

- `HIGH-CPG-DATAFLOW`：DDG已证明敏感来源流到出口；
- `HIGH-CPG-CONTROLFLOW`：CFG/调用图已证明认证顺序不完整或强度不足；
- `HIGH-CPG-SEMANTIC`：调用参数直接违反约束；
- `MEDIUM-SENSITIVE-NAME`：只有敏感名称和出口证据，需要人工确认数据分类。

该实现是静态证据检查。运行时反射、动态生成SQL/URL、外部身份网关策略和部署层TLS，
若源码CPG中不可见，会按“未证明”处理，不能替代运行时配置核验和渗透测试。
