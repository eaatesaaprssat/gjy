# Python 密码 API 分析器：Joern CPG 主导 + CrySL 式协议语义

## 0. 大项目 import 预过滤

`analyzer.py` 在 AST/Joern 分析前调用 `source_filter.py`，解析每个文件的
`import` / `from ... import ...`，并逐条匹配 `rules/semantic/*.protocol.json` 的 `SPEC`。
只有直接导入某个 SPEC 的 `.py` 文件才进入分析，且该文件只允许执行命中的规则；
导入同一密码库不会再启用整套库规则，本地模块的间接传递也不会使调用方自动进入检测。

没有命中规则库时返回 `SKIPPED`，不会生成 CPG。JSON 使用 `filesDiscovered`、
`filesScanned`、`filesSkippedByLibraryFilter`、`fileRuleMatches` 和
`filterMode=PROTOCOL_SPEC_IMPORT` 记录过滤依据。语义引擎在处理 Joern CALL 节点时还会
按所属文件再次限制规则。系统风险列表展示简洁结论，完整 CPG 数据流仍保留
在 JSON 中供技术报告查看。

旧的 `PY-CRYPTO-*` AST 写死规则不再输出告警。AST 仅承担语法解析、别名和值来源精化；
最终可报告问题全部来自 `rules/semantic/*.protocol.json` 的 ORDER、参数约束与谓词语义。

本目录是系统的 Python 密码 API 检测模块。系统默认要求 Joern 成功生成 CPG，
再由 CrySL 式规则检查函数内和跨函数的调用顺序、参数约束及安全属性。Python AST
只负责把动态语言中的字段、字面量和对象绑定精化到 CPG 节点，不再作为系统默认降级结果。

## 1. 最终执行路线

```text
上传项目
  ├─ Java语言路由：仅Python项目进入本分析器
  ├─ Python AST局部参数预检查
  │    ├─ import/别名还原
  │    ├─ 常量与参数值解析
  │    ├─ 国密参数约束
  │    └─ 弱算法、ECB、固定IV、verify=False等规则
  ├─ joern-parse --language PYTHONSRC
  │    └─ 生成joern-cpg/cpg.bin
  ├─ queries/python_protocol_facts.sc
  │    ├─ 导出AST父子边
  │    ├─ 导出CFG控制流边
  │    ├─ 导出调用点和caller到callee调用边
  │    └─ 导出DDG/REACHING_DEF数据依赖边
  ├─ semantic_protocol.py
  │    ├─ 将规则事件绑定到Joern CALL节点
  │    ├─ 加载CrySL式协议规则
  │    ├─ 函数内状态机检查INTRA
  │    ├─ 调用图分派、形参实参映射、返回对象摘要并检查INTER
  │    ├─ 按堆对象区分多层字段值和字段中的协议对象
  │    ├─ 用CFG验证同一函数内连续协议事件的可达顺序
  │    ├─ 用DDG反向追踪约束参数的来源
  │    └─ 检查ORDER/CONSTRAINTS/REQUIRES/ENSURES
  └─ 合并为python-findings.json并进入Java风险报告
```

## 2. 为什么采用“CPG 主导 + AST 精化 + 语义规则”

AST 适合快速、精确地读取 Python 字面量、关键字参数、import 别名和对象赋值。例如，SM4 密钥是否为 16 字节，直接读取 AST 比构建完整图更简单。

CPG 负责项目级结构。Joern 的 `pysrc2cpg` 把 Python 代码转换为 AST、CFG、
调用图和 DDG。协议事件必须能匹配 Joern `CALL` 节点才进入状态机，报告的
`dataFlow` 会携带 `CPG-CALL`、`CPG-CFG` 和 `CPG-DDG` 证据。AST 只补足
Python CPG 对动态字段接收者和常量值表达不完整的部分。

CrySL 式规则负责表达“正确使用方法”。它不只检查某一行是否出现危险值，还描述对象允许经历的事件序列：

```text
CryptSM4() -> set_key() -> crypt_cbc()
```

如果 `crypt_cbc()` 出现在 `set_key()` 之前，即使两个调用位于不同函数，协议状态机也会报告错误。

## 3. CrySL 式规则语义

规则放在 `rules/semantic/*.protocol.json`。

| 本实现字段 | CrySL 含义 | 本实现作用 |
|---|---|---|
| `SPEC` | 规则绑定的类型 | 定义抽象密码对象，例如 `gmssl.sm4.CryptSM4` |
| `OBJECTS` | 参与约束的对象 | 声明 key、iv、nonce、mode 等参数角色 |
| `EVENTS` | API 调用映射 | 把构造函数、实例方法映射为 `create`、`setKey`、`finalize` 等事件 |
| `ORDER` | 合法调用序列 | 使用有限状态机描述合法事件顺序 |
| `CONSTRAINTS` | 值约束 | 检查长度、禁止值、安全来源和 nonce 复用 |
| `REQUIRES` | 前置安全属性 | 在事件执行时查询全局谓词仓库；缺失时产生 `REQUIRES` 问题 |
| `ENSURES` | 后置安全属性 | 顺序、约束和前置谓词都成立时生成跨对象谓词 |
| `NEGATES` | 属性失效 | 在指定事件后撤销已生成谓词，后续对象不能继续依赖 |

### 3.1 ORDER 的实现

SM4 规则的核心状态转换如下：

```json
{
  "start": "START",
  "accepting": ["READY", "USED"],
  "transitions": [
    ["START", "create", "CREATED"],
    ["CREATED", "setKey", "READY"],
    ["READY", "cryptCbc", "USED"]
  ]
}
```

当对象处于 `CREATED` 状态却发生 `cryptCbc` 事件时，状态机找不到合法转换，因此输出 `PY-SEM-GMSSL-SM4-ORDER`。

### 3.2 CONSTRAINTS 的实现

当前引擎实现以下约束类型：

- `argumentLength`：参数长度必须属于允许集合；
- `argumentMinLength` / `argumentMaxLength`：参数长度不能超出安全范围；
- `argumentMin` / `argumentMax`：迭代次数、密钥位数、标签长度等数值范围；
- `argumentAllowed`：参数只能取允许值，例如 RSA 公钥指数 65537；
- `argumentPresent` / `argumentNotNone`：必需参数不能缺失或为 `None`；
- `secureSource`：参数不能是硬编码常量或弱随机数；
- `argumentNotContains`：参数表达式不能包含禁止值，例如 `MODE_ECB`；
- `argumentContains`：参数必须包含 OAEP、AES 等指定安全构造；
- `apiForbiddenContains`：直接根据被调用 API 判定旧算法；
- `forbidden`：该事件本身禁止使用，例如 SM4-ECB；
- `nonReuse`：同一对象不能重复使用同一个 nonce；
- `pairNonReuse`：项目范围内不能复用同一 key/IV 组合。

参数既可按位置读取，也可通过 `keyword` 读取关键字参数。因此
`PBKDF2HMAC(iterations=1000, salt=b"fixed")` 与位置参数写法会得到相同检查结果。
引擎还支持 `PBKDF2HMAC(...).derive(...)` 这类链式调用和返回对象继续绑定。

示例：

```json
{
  "event": "setKey",
  "kind": "argumentLength",
  "argument": 0,
  "allowed": [16],
  "message": "SM4密钥必须为16字节"
}
```

## 4. INTRA 函数内检查

入口位于 `semantic_protocol.py` 的 `ProtocolProject._eval_statements()`、`_process_call()` 和 `_apply_event()`。

1. 识别构造调用并为返回变量创建协议对象；
2. 递归读取赋值、返回、条件、循环、`with`、异常块及表达式内部的对象方法调用；
3. 将调用映射为规则事件；
4. 根据当前状态查询合法转换；
5. 检查事件对应的参数约束；
6. 在函数结束后检查对象是否停留在允许的终止状态。

例子：

```python
ctx = cipher.encryptor()
ctx.finalize()
ctx.update(b"data")
```

`finalize()` 把对象从 `OPEN` 转为 `FINAL`。`FINAL` 状态没有 `update` 转换，因此报告函数内调用顺序错误。
`out += ctx.update(data)`、`return ctx.finalize()` 和嵌套调用中的事件也会进入同一状态机，
不再只处理“单独占一行”的调用语句。

## 5. INTER 跨函数检查

入口位于 `semantic_protocol.py` 的 `_eval_function()`。协议引擎在调用本地函数时执行参数替换：

```python
def configure(cipher, key):
    cipher.set_key(key, sm4.SM4_ENCRYPT)

def encrypt(cipher, data):
    return cipher.crypt_cbc(iv, data)

def run(data):
    cipher = sm4.CryptSM4()
    encrypt(cipher, data)
    configure(cipher, key)
```

执行逻辑：

1. `run()` 创建对象，状态为 `CREATED`；
2. 调用 `encrypt(cipher, data)` 时，把实参对象映射到形参 `cipher`；
3. `encrypt()` 中的 `crypt_cbc()` 继续操作同一对象；
4. 状态仍为 `CREATED`，合法后续事件只有 `setKey`；
5. 输出 `CPG协议-INTER` 问题，并在 `dataFlow` 中记录调用栈和历史事件。

Joern 查询产生的 `callEdges` 用来分派同名本地函数并提供项目级 caller/callee 证据；
普通 Python 工厂函数返回的协议对象会以 `EvalResult` 返回摘要继续绑定到调用方，分配标识加入
调用上下文，因此不同调用点返回的对象不会天然共享状态。Python AST 用来补足动态语言中对象
接收者和实参绑定的精度。这样可以降低只依赖 Python CPG 类型推断造成的漏报。

当两个协议事件发生在同一 Joern caller 内时，`_cfg_reachable()` 会在 `cfgEdges` 上检查前一
调用节点能否到达后一节点；成功后记录 `CPG-CFG-PATH`。参数无法由局部常量直接确定时，
`_cpg_ddg_trace()` 从当前调用沿 `REACHING_DEF` 反向追踪来源，并把证据写入报告。

### 5.1 Field-sensitive 字段敏感分析

字段敏感实现位于 `semantic_protocol.py` 的 `HeapObject`、`field_values`、
`field_objects`、`_reference_for_expr()`、`_resolve_frame_value()` 与 `_allocation_context()`。

执行过程如下：

1. `obj = BaseRunner(value)` 为该构造点建立堆对象，并把实参传入 `__init__`；
2. `self.argument = argument` 写入键为 `(堆对象, 字段名)` 的字段值表；
3. `self.ctx = hashes.Hash(...)` 把协议对象引用写入字段对象表，而不是只记一个字段名称；
4. `obj.inner.ctx` 逐层解析每个宿主对象；读取 `obj.argument` 时按具体堆对象取回值，调用
   `obj.inner.ctx.update()` 时取回同一个协议状态机；
5. 调用 `obj.finish()` 等成员方法时绑定 `self`，因此状态可跨成员方法传播；
6. 协议对象分配标识包含宿主实例上下文，两个不同实例的同名字段不会直接共享状态。

在此基础上，分析器按照 Frantz 等人在 Cryptolation 中使用的 def-use 思路，为字段增加
显式的“定义节点到使用节点”链：

1. 从 Joern `calls` 中识别 `<operator>.assignment` 和 `<operator>.fieldAccess` 节点；
2. 字段写入时，把 Joern assignment 节点与 `(堆对象, 字段名)` 绑定为字段定义；
3. 密码 API 参数读取字段时，匹配同一堆对象和字段的 Joern fieldAccess 使用节点；
4. 结合构造函数/成员方法的实参与形参映射，把 `Class(value) → self.field = value` 连接起来；
5. 通过本地函数和成员方法调用图传播同一堆对象，可跨 `configure()`、`set_iv()`、`encrypt()`；
6. 最终报告 `CPG-FIELD-DEFUSE(def#... -> use#...)`，并保留常量传播后的真实值和硬编码属性。

因此 `wrapper = Options(fixed_iv)`、`wrapper.set_iv(fixed_iv)` 或跨函数传递后再调用
`AES.new(..., iv=wrapper.iv)`，都能恢复到固定 IV 的定义位置，而不只是看到字段名称。

例如 `obj.argument = ssl.PROTOCOL_SSLv2` 后再把 `obj.argument` 传给
`ssl.wrap_socket(ssl_version=...)`，规则能恢复字段来源并报告弱协议；把
`Hash` 上下文放在 `self.ctx` 中，先在一个成员方法 `finalize()`、再在另一成员方法
`update()`，会报告 `CPG协议-INTER` 顺序错误。

报告统计包含 `heapObjectCount`、`fieldValueCount`、`fieldObjectCount`、
`fieldSensitiveReadCount`、`returnObjectPropagationCount`、`callGraphDispatchCount`、
`cfgValidatedTransitionCount` 和 `ddgValueRefinementCount`，便于确认字段、返回值以及各类
CPG 图确实参与分析。`cpgFieldDefinitionCount`、`cpgFieldUseCount` 和
`cpgFieldDefUseCount` 分别表示 Joern 字段定义、字段使用以及成功连接的 def-use 边数。
当前是静态分配点抽象；同一分配点
在复杂循环或工厂中反复创建的运行时对象仍可能合并，这是静态分析的保守边界。

## 6. 已实现的 53 份协议规则

规则目录为 `rules/semantic`，当前包含 18 份 `cryptography`、14 份
PyCryptodome、20 份国密及标准兼容语义和 1 份 Python `ssl` 规则；系统运行时以
`semanticRuleCount` 的实际值为准。

### 6.1 pyca/cryptography

- `Cipher` 与 `CipherContext`：禁用 ECB/旧算法，检查 `authenticate_additional_data → update → finalize`，禁止 finalize 后继续使用；
- AEAD：AES-GCM、AES-CCM、ChaCha20-Poly1305 的密钥、nonce、nonce 复用和 encrypt/decrypt 顺序；
- Hash、HMAC、CMAC：弱哈希、密钥来源、`update → finalize/verify` 生命周期；
- PBKDF2HMAC、scrypt、HKDF：随机盐、盐长度、迭代/成本参数、弱哈希和一次性对象语义；
- RSA、EC、Ed25519/Ed448、X25519/X448：密钥生成强度、OAEP、弱摘要、私钥导出保护、sign/decrypt/exchange 调用；
- PEM/DER/SSH 私钥和公钥加载：私钥口令、verify/encrypt/serialize；
- Fernet：密钥来源以及 encrypt/decrypt/rotate 使用。

### 6.2 PyCryptodome

- AES 与 ChaCha20-Poly1305：密钥、模式、nonce 和认证标签完成性；
- DES、3DES、RC2、RC4、Blowfish、CAST：作为旧密码直接报告；
- Hash、HMAC、CMAC：弱哈希、密钥来源及 digest/verify 生命周期；
- PBKDF2、scrypt、HKDF：盐、成本参数、哈希和输入密钥材料；
- RSA/ECC 密钥：位数、指数、曲线和私钥导出；
- RSA-OAEP 与 PKCS#1 v1.5 加密：OAEP 哈希检查，禁止新代码使用 v1.5 加密；
- PSS、PKCS#1 v1.5 签名、DSS/ECDSA、EdDSA：`new → sign/verify` 协议。

### 6.3 国密完整算法族

- SM2：`CryptSM2`、`Sm2Key`、`Sm2Signature` 的密钥生成/导入、加解密、签名验签、随机数 k 和用户 ID 语义；
- SM2 证书：`create → import_pem → verify_by_ca_certificate`；
- SM3：一次性 `sm3_hash` 与 `Sm3.update → digest/reset`；
- HMAC-SM3：密钥不少于 16 字节、密钥来源、`update → generate_mac`；
- PBKDF2-SM3：随机盐、盐长度、迭代次数和导出长度；
- SM4：py-gmssl `CryptSM4`，以及 GmSSL-Python `Sm4Cbc/Sm4Ctr/Sm4Gcm`；检查 16 字节密钥、IV、GCM 标签、finish 和 key/IV 复用；应用层直接使用 `Sm4` 单分组接口会提示 ECB 风险；
- SM9 加密：主密钥生成/导入、用户私钥提取、主公钥加密和非空用户标识；
- SM9 签名：`update → sign/verify`，验签必须给出主公钥与签名方 ID；
- ZUC：16 字节密钥和 IV、key/IV 复用、`update → finish`，并提示必须配合 HMAC-SM3 提供完整性。

### 6.4 Python 标准库 TLS

- `ssl.wrap_socket(..., ssl_version=...)` 和 `ssl.SSLContext(protocol)`：允许 TLS 客户端、
  TLS 服务端及兼容 TLS 配置，禁止 SSLv2、SSLv3、TLS 1.0 与 TLS 1.1；
- 协议常量即使先写入自定义对象字段，再通过 `obj.field` 传入，也由字段敏感分析恢复。

原有 AST 规则仍同时生效，负责 `hashlib`、`requests.verify=False`、TLS 参数、
更多字面量和国密参数检查。协议规则处理“对象在时间上的正确使用”，AST 规则处理
“单个调用点的局部错误”，两者结果合并而不是互相替代。

## 7. Joern 查询实现

### 7.1 构图

`cpg_adapter.py::build_cpg_facts()` 执行：

```text
joern-parse.bat <project> --language PYTHONSRC --output <work>/cpg.bin
```

当前已用 Joern 4.0.670 验证。

### 7.2 查询

`queries/python_protocol_facts.sc` 导出：

- `methods`：方法名、完整名、文件和行号；
- `calls`：调用目标、接收者、参数、调用者和位置；
- `callEdges`：调用点对应的 caller/callee 边。
- `astEdges`：语法节点之间的父子关系；
- `cfgEdges`：同一方法内可能执行顺序；
- `ddgEdges`：`run.ossdataflow` 生成的 `REACHING_DEF` 数据依赖。

`cpgStats` 会分别记录四类边数量；`protocolStats.cpgBackedEventCount` 表示实际进入
协议状态机的 CPG 调用事件数，`cpgUnmatchedCallCount` 表示无法绑定 CPG 节点的源码调用数；
`callGraphDispatchCount`、`cfgValidatedTransitionCount`、`ddgValueRefinementCount` 分别证明
调用图分派、CFG 顺序验证和 DDG 参数来源精化实际发生。

Windows 版 Joern 4.0.670 的 `.bat` 启动器会错误拆分 `--param key=value`。`cpg_adapter.py::_query_command()` 使用 JDK 21 直接启动 Joern 的 `ReplBridge`，只是绕过批处理参数解析缺陷，并未绕过 Joern 查询引擎。

JDK 查找顺序：

1. `CRYPTO_JOERN_JAVA_HOME`；
2. `JAVA_HOME`；
3. `D:\jdk`；
4. PATH 中的 `java`。

## 8. 代码位置

| 文件 | 作用 |
|---|---|
| `analyzer.py` | 总入口；运行 AST、Joern 和语义规则并合并结果 |
| `cpg_adapter.py` | 查找 Joern、生成 CPG、执行查询、保留中间结果 |
| `queries/python_protocol_facts.sc` | Joern CPGQL/Scala 查询脚本 |
| `semantic_protocol.py` | 规则加载、状态机、INTRA/INTER 检查 |
| `rules/semantic/*.protocol.json` | CrySL 式协议规则 |
| `rules/commercial/*.json` | 原有国密参数规则 |
| `tests/test_semantic_protocol.py` | 协议引擎测试 |
| `tests/fixtures/inter_protocol` | 跨函数安全/不安全示例 |
| `system/.../PythonCryptoAnalysisService.java` | Java 启动分析器、传递 Joern 配置、生成报告 |
| `system/.../PythonCryptoAnalysisResult.java` | 接收 CPG 和协议统计信息 |

## 9. 命令行运行

### 9.1 要求 Joern 必须成功

```bat
python analyzer.py ^
  --project examples ^
  --output result.json ^
  --cpg-mode required ^
  --joern-home "E:\ideal\project\crypto\python-analyzer\joern\joern-cli" ^
  --cpg-work-dir .analysis-work\joern ^
  --cpg-timeout 600
```

### 9.2 三种模式

- `required`：默认模式；Joern 失败时整个 Python 分析标记为 `FAILED`，不执行协议语义检查；
- `auto`：仅供调试，显式选择后才允许 Joern 失败时保留 AST 降级结果；
- `off`：只运行原有 AST 检查。

系统配置项：

```text
crypto.python.cpg.mode=required
crypto.joern.home=E:\ideal\project\crypto\python-analyzer\joern\joern-cli
crypto.python.cpg.timeout.seconds=600
```

对应环境变量：

```text
CRYPTO_PYTHON_CPG_MODE
CRYPTO_JOERN_HOME
CRYPTO_PYTHON_CPG_TIMEOUT_SECONDS
CRYPTO_JOERN_JAVA_HOME
```

### 9.3 页面系统为什么曾显示 Joern 失败

WAR 中只打包分析脚本、查询和规则，不复制 Joern 完整运行时。旧版 Java 服务在
Tomcat 中找到 `WEB-INF/python-analyzer/analyzer.py` 后，没有继续定位源码目录下的
`python-analyzer/joern/joern-cli`，且默认模式为 `auto`，因此报告显示 Joern 失败却仍有
AST 结果。现在 `PythonCryptoAnalysisService.locateJoernHome()` 会沿分析器及其父目录自动
寻找外置 Joern，默认传入 `required`；找不到时立即给出配置错误，不再生成“看似完整”的报告。

IDEA Tomcat 还会把远程调试/JMX 参数放入 `JAVA_OPTS`，默认占用 1099 端口。Joern 的
Windows 启动器会把继承的 `JAVA_OPTS` 当作自己的 JVM 参数，导致 Joern 子进程再次绑定
1099 并报 `Port already in use`。`PythonCryptoAnalysisService` 和
`cpg_adapter.py::_run()` 现在都会清除 `JAVA_OPTS`、`CATALINA_OPTS`、`JPDA_OPTS`、
`JDK_JAVA_OPTIONS`、`JAVA_TOOL_OPTIONS`、`_JAVA_OPTIONS` 与 `JOERN_CLI_OPTS`，再显式传入
`CRYPTO_JOERN_JAVA_HOME`，因此 Tomcat 与 Joern 使用独立的 JVM 启动参数。

## 10. 中间结果

| 文件 | 内容 |
|---|---|
| `python-findings.json` | 合并后的最终 Python 检测结果 |
| `joern-cpg/cpg.bin` | Joern CPG |
| `joern-cpg/python-protocol-facts.json` | 方法、调用点、AST/CFG/调用图/DDG 边 |
| `joern-cpg/joern-parse.log` | pysrc2cpg 构图日志 |
| `joern-cpg/joern-protocol-query.log` | 查询脚本编译与执行日志 |
| `python-analyzer.log` | Java 启动 Python 分析器的总日志 |

JSON 顶层新增：`analysisMode`、`cpgStatus`、`cpgMessage`、`cpgStats`、`cpgArtifacts`、`semanticRuleCount`、`protocolStats.intraFindingCount` 和 `protocolStats.interFindingCount`。

## 11. 新增一条协议规则

1. 在 `rules/semantic` 复制最接近的 `.protocol.json`；
2. 修改唯一 `ID` 和 `SPEC`；
3. 在 `EVENTS` 中使用 `api` 正则匹配构造函数，使用 `method` 匹配实例方法；
4. 在 `ORDER.transitions` 中定义状态机；
5. 在 `CONSTRAINTS` 中添加参数约束；
6. 在 `tests` 增加一个正确样例和一个错误样例；
7. 运行 `python -m unittest discover -s tests -v`；
8. 使用 `--cpg-mode required` 再执行一次真实 Joern 端到端测试。

### 11.1 可执行谓词写法

结构化谓词会参与分析；旧规则中的纯字符串条目仅作为说明保留。

```json
{
  "EVENTS": {
    "createSign": [{
      "api": ".*Sm2Signature$",
      "bind": "return",
      "binds": {"key": {"argument": 0}}
    }]
  },
  "REQUIRES": [
    {"predicate": "sm2PrivateKey", "arguments": [{"binding": "key"}], "after": "createSign"}
  ],
  "ENSURES": [
    {"predicate": "sm2SignatureCompleted", "arguments": ["this"], "after": "sign"}
  ],
  "NEGATES": [
    {"predicate": "sm2SignatureCompleted", "arguments": ["this"], "after": "reset"}
  ]
}
```

谓词以 `(名称, 参数对象)` 为键；对象由分配点标识。`ENSURES` 只有在 `ORDER`、
`CONSTRAINTS` 和相关 `REQUIRES` 均满足时才生效。跨函数直接参数传递会保留对象标识，
因此调用方产生的谓词可以在被调函数中消费。

## 12. 白名单规则与验证结果

- 53 份 `.protocol.json` 规则全部启用白名单语义并通过 JSON 与必需字段校验；
- 规则分布：cryptography 18、PyCryptodome 14、国密及标准兼容配置 20、Python `ssl` 1；
- 白名单不再把未知值默认视为安全：明确违规为 `CONSTRAINT/HIGH`，无法静态证明为 `UNPROVEN/MEDIUM`；
- 每条协议结果携带 `standardBasis`，区分国标、官方库接口和项目策略；
- 36 个 Python 自动化测试全部通过；
- INTRA：检测 `finalize()` 后继续 `update()`；
- INTER：检测跨函数 `crypt_cbc()` 先于 `set_key()`；
- INTER 安全样例无调用顺序告警；
- AEAD nonce 复用检查通过；
- cryptography：PBKDF2 固定短盐、低迭代、SHA-1，RSA 1024 位/指数 3，Cipher ECB 均能命中；
- PyCryptodome：DES、PBKDF2 固定盐/低迭代/SHA-1 均能命中；
- 非国密必要顺序：cryptography 的 Hash/HMAC/CMAC/CipherContext 与 PyCryptodome 的
  Hash/HMAC/CMAC/AEAD/签名对象均执行生命周期状态机；已验证 HMAC `digest()` 后继续
  `update()` 会命中；
- Field-sensitive：已验证自定义对象字段中的 `ssl.PROTOCOL_SSLv2` 可追踪到危险参数，
  `self.ctx` 可跨成员方法保持密码对象状态，多层 `holder.inner.ctx` 可传播协议对象，
  不同实例的同名字段不会直接串扰；
- Joern 字段 def-use：已验证固定 IV 经构造函数字段、setter、成员方法以及多个本地函数传播后，
  仍可在 PyCryptodome `AES.new(..., iv=obj.field)` 处恢复定义节点、使用节点和硬编码值；
- 普通工厂函数返回密码对象、跨多个函数继续使用、表达式内部调用和不同调用点对象隔离均已覆盖测试；
- 综合 Joern 验证样例得到 657 条 AST 边、285 条 CFG 边、108 条调用边、407 条 DDG 边；
  10 个协议事件全部匹配 CPG，调用图分派 6 次、返回对象传播 1 次、字段敏感读取 5 次、
  DDG 来源精化 4 次、CFG 连续事件验证 2 次；
- 国密：SM2 签名/验签模式错配、SM4 错误分组长度、SM9 未初始化或公钥对象提取用户私钥、ZUC/EEA3 错误参数均能命中，正确 SM3 生命周期无告警；
- Joern 4.0.670 真实构图和查询成功；
- 不安全跨函数样例：15 个调用、15 条调用边、3 个协议问题；
- 安全跨函数样例：21 条调用边、0 个问题；
- Java 系统模块 Maven 编译成功。

综合不安全示例位于 `examples/semantic_coverage_unsafe.py`。仅运行协议引擎时，
当前会建立 7 个协议对象并产生 18 条精细语义问题，覆盖 cryptography、
PyCryptodome、SM9 与 ZUC。

## 13. 当前边界

- Python 动态反射、运行时 monkey patch 和 `eval()` 无法可靠静态解析；
- 多态调用依赖 Joern 类型传播和 AST 别名信息，复杂框架可能仍有未知目标；
- 当前跨过程参数替换支持位置参数、关键字参数和直接变量传递；复杂 `*args/**kwargs` 仍需扩展；
- 字段敏感分析支持直接属性读写、构造函数字段初始化、字段中的协议对象以及成员方法间传播；
  描述符、`setattr/getattr`、动态字段名和容器内部对象仍按未知值处理；
- 分支采用保守分析，复杂循环和异常路径可能产生误报；
- nonce 复用目前在静态可识别为同一值或同一来源表达式时报告，不能代替运行时全局唯一性监控。
- 结构化 `REQUIRES/ENSURES/NEGATES` 已支持跨对象谓词传播、事件绑定、撤销和跨函数参数传递；
  仍为纯字符串的旧条目只作为规则说明，不参与求解。
- 普通函数直接返回的协议对象已经通过返回摘要传播；生成器、协程、容器包装返回、闭包捕获和
  高阶回调仍需专门的上下文与别名模型；
- 密钥、盐、nonce 来自数据库、KMS、配置中心或自定义封装时，白名单会报告 `UNPROVEN`，
  表示需要人工或运行时证据，而不是直接判定为漏洞或安全。
- GmSSL-Python 当前不提供 128-EEA3、128-EIA3 和 SM9 密钥交换 API；系统提供标准兼容参数配置，
  但不会虚构已经具备的库调用能力。接入真实第三方实现时必须按其确切函数签名增加适配器。

## 14. 技术依据

- Frantz 等，Methods and Benchmark for Detecting Cryptographic API Misuses in Python，
  IEEE TSE 2024：def-use、前向/后向切片、别名和跨过程字段传播思路；
- Joern Python 前端：<https://docs.joern.io/frontends/python/>
- Joern 数据流步骤：<https://docs.joern.io/cpgql/data-flow-steps/>
- PyCryptodome API：<https://www.pycryptodome.org/>
- GmSSL-Python API：<https://gmssl.github.io/GmSSL-Python/>
- pyca/cryptography AEAD：<https://cryptography.io/en/stable/hazmat/primitives/aead/>
- pyca/cryptography 对称密码：<https://cryptography.io/en/stable/hazmat/primitives/symmetric-encryption/>
- Python 密码服务与安全提示：<https://docs.python.org/3/library/crypto.html>、<https://docs.python.org/3/library/security_warnings.html>
- py-gmssl：<https://github.com/py-gmssl/py-gmssl>

规则结构借鉴 CrySL 的对象、事件、顺序、约束和谓词思想；跨过程证据由 Joern CPG 提供，Python 动态语义精化由 AST 层完成。

完整的国标条款、库接口和白名单约束映射见 `rules/semantic/WHITELIST_RULES.md`。
