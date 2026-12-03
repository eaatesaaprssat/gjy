# C/C++ 密码 API 分析器：Joern c2cpg + C/C++ CrySL 式 DSL

## 0. 大项目 include 预过滤

`analyzer.py` 在启动 Joern 前调用 `source_filter.py`。每条 `.ccrysl` 规则使用
`IMPORT` 把逻辑 `SPEC` 映射到实际头文件；过滤器只保留直接 include 某条规则头文件的源文件，
并为每个文件生成独立的允许规则集合。没有直接命中 SPEC/IMPORT 的文件不会进入 Joern：

- `LIBRARY OpenSSL` 对应 `#include <openssl/...>`；
- `LIBRARY GmSSL` 对应 `#include <gmssl/...>`；
- `LIBRARY mbedTLS` 对应 `#include <mbedtls/...>`；
- `LIBRARY libsodium` 对应 `sodium.h` 或 `sodium/...`。

未命中规则的普通 C/C++ 文件不会进入 c2cpg。整个项目没有命中时返回 `SKIPPED`，
不会启动 Joern。JSON 中的 `filesDiscovered`、`filesScanned`、
`filesSkippedByLibraryFilter`、`fileRuleMatches` 和 `filterMode=CCRYSL_SPEC_IMPORT`
可核验逐文件筛选结果。语义引擎处理 Joern CALL 节点时会再次检查文件允许的规则。

系统风险列表只保存规则、位置、算法/API、问题、实际值、要求和建议。完整
AST/CFG/DDG 证据保留在中间结果 JSON，不再拼接到风险列表，避免页面出现整段源码。

本目录是系统独立的 C/C++ 密码 API 语义分析模块。`regex-analyzer` 仅作为低危
正则补充层；识别到 `.c/.cc/.cpp/.cxx/.h/.hpp` 后，主引擎执行：

```text
C/C++源码
  -> Joern c2cpg
  -> AST + CFG + Call Graph + DDG/REACHING_DEF
  -> C/C++别名、指针、字段和跨函数参数传播
  -> 加载.ccrysl白名单规则
  -> ORDER有限状态机 + 参数约束
  -> JSON中间结果 + 系统风险报告
```

## 1. 第一步：语言识别与 Joern CPG

入口为 `analyzer.py`。它只收集以下扩展名：

```text
.c .cc .cpp .cxx .h .hh .hpp .hxx
```

`cpg_adapter.py` 查找 Joern 的顺序为：

1. `--joern-home`；
2. `CRYPTO_JOERN_HOME` / `JOERN_HOME`；
3. 当前目录的 `joern/joern-cli`；
4. 复用同级 `python-analyzer/joern/joern-cli`；
5. 项目同级 `../joern/joern-cli`；
6. PATH。

实际构图命令：

```bat
joern-parse <project> --language C --output <work-dir>\cpg.bin
```

Joern 官方的 `c2cpg` 前端同时处理 C 和 C++。查询脚本
`queries/cpp_protocol_facts.sc` 执行 `run.ossdataflow`，导出：

- `methods`、`parameters`：方法与形参，用于跨过程实参/形参映射；
- `calls`：普通函数、C++方法和 `<operator>.*` 调用；
- `callEdges`：调用点到被调函数；
- `astEdges`：表达式和语句结构；
- `cfgEdges`：同一函数内可能执行顺序；
- `ddgEdges`：`REACHING_DEF` 数据依赖；
- `literals`、`identifiers`：常量、变量、类型和位置。

参考：

- <https://docs.joern.io/frontends/>
- <https://docs.joern.io/cpgql/data-flow-steps/>
- <https://docs.joern.io/cpgql/complex-steps/>

## 2. 第二步：别名分析

实现位于 `semantic_engine.py` 的 `_index_assignments()`、`_apply_assignment()`、
`_resolve_value()` 和 `_resolve_object()`。

### 2.1 普通变量别名

```cpp
EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
EVP_CIPHER_CTX *alias = ctx;
EVP_EncryptUpdate(alias, ...);
```

Joern 把赋值表示为 `<operator>.assignment`。引擎记录：

```text
ctx   -> protocol-object-1
alias -> protocol-object-1
```

因此通过 `alias` 调用仍然更新同一个协议状态机。

### 2.2 指针与取地址

`_canonical()` 消除不影响对象身份的 `&`、`*`、空白和简单类型转换：

```text
&ctx, *ctx, ctx -> ctx
```

这使 GmSSL 常见的 `sm3_init(&ctx)`、`sm3_update(&ctx, ...)` 可以关联同一对象。

### 2.3 C/C++结构体字段

```cpp
holder.context = EVP_CIPHER_CTX_new();
EVP_CIPHER_CTX *alias = holder.context;
```

字段路径 `holder.context` 作为独立别名键，既不会和其他字段混淆，也能继续传播到
`alias`。协议对象键还包含规则编号和调用上下文，因此 `EVP_PKEY_CTX_free` 不会再把
RSA 加密上下文误归到 RSA 密钥生成规则；同一分配点在不同调用上下文中也不会无条件合并。
因此支持基本 field-sensitive、rule-sensitive 和 call-site-sensitive 分析。

### 2.4 全局常量和数组

Joern 全局方法 `<global>` 中的赋值会进入 `global_values`：

```c
static const unsigned char key[16] = "0123456789abcdef";
```

引擎恢复 `key` 的长度、硬编码属性和源码位置。字符串、数值、数组初始化器及
`RAND_bytes`、`RAND_priv_bytes`、`randombytes_buf` 等安全随机来源会分别建模。

### 2.5 跨函数别名

调用图确定本地被调函数，`parameters` 提供形参顺序：

```c
consume(ctx);

void consume(EVP_CIPHER_CTX *argument) {
    EVP_EncryptUpdate(argument, ...);
}
```

调用方 `ctx` 对象被绑定到被调函数 `argument`，所以跨函数仍保持同一状态。
报告分类为 `CPG协议-INTER`。

## 3. 第三步：C/C++ CrySL 式 DSL

规则扩展名为 `.ccrysl`，分为：

```text
rules/common       常见算法和密码库
rules/commercial   国密算法
```

规则不是 Python 代码，也不是写死在分析器里的 `if/else`。新增 API 主要通过编写
DSL 文件完成。

### 3.1 DSL 示例

```text
RULE CPP-GMSSL-SM3
SPEC GmSSL.SM3_CTX
LIBRARY GmSSL
STANDARD GB/T 32905-2016 and GmSSL SM3 API
POLICY WHITELIST
START START
ACCEPT FINAL

EVENT init   CALL "^sm3_init$"   BIND receiver RECEIVER 0
EVENT update CALL "^sm3_update$" RECEIVER 0
EVENT final  CALL "^sm3_finish$" RECEIVER 0

ORDER START init READY
ORDER READY update ACTIVE
ORDER ACTIVE update ACTIVE
ORDER READY final FINAL
ORDER ACTIVE final FINAL
END
```

### 3.2 EVENT

```text
EVENT <事件名> CALL <API正则> [BIND return|receiver|call] [RECEIVER 参数序号]
```

- `BIND return`：API 返回新对象，例如 `EVP_CIPHER_CTX_new()`；
- `BIND receiver`：第一个初始化调用创建栈对象，例如 `sm3_init(&ctx)`；
- `BIND call`：一次性 API，每次调用单独形成协议对象；
- `RECEIVER n`：第 `n` 个源码实参承载对象身份，序号从 0 开始。

### 3.3 ORDER

```text
ORDER <源状态> <事件> <目标状态>
```

引擎为每个抽象对象维护状态。不存在合法转换就报告 `-ORDER`。例如：

```c
EVP_EncryptUpdate(ctx, ...);  // 此时只有ALLOCATED
EVP_EncryptInit_ex(ctx, ...);
```

会报告“`ALLOCATED` 状态不允许 `update`，应先执行 `init`”。

### 3.4 CONSTRAINT

```text
CONSTRAINT <事件> ARG <序号> <约束类型> [值] [WHENARG n 正则] MESSAGE "说明"
```

已实现：

- `LENGTH`：字节长度白名单；
- `MIN` / `MAX`：数值上下界；
- `ALLOWED`：允许值；
- `NOT_CONTAINS`：禁止算法或模式名称；
- `SECURE_SOURCE`：禁止硬编码和弱随机来源；
- `NON_NULL`：参数必须存在且不能为 `NULL/nullptr`；
- `FORBIDDEN`：该事件直接禁止。
- `RETURN_CHECKED`：调用结果必须进入条件判断、比较、逻辑表达式，或赋值后再检查；
- `PRIVATE_RANDOM`：密钥/私密材料要求使用 `RAND_priv_bytes`；
- `NOT_HARDCODED`：禁止固定字面量或固定数组作为材料来源。
- `RAW_MESSAGE`：根据参数名和数据流提示“已摘要数据再次进入 DigestSign”的可能性；
- `SM2_SETUP`：检查 SM2 `DigestSignInit` 前是否设置 ID 并绑定 `EVP_PKEY_CTX`。

`WHENARG` 用于条件化约束。例如只有 CBC/CTR/GCM 等需要 IV/nonce 的模式才检查
IV 来源，ECB 的 `NULL` 不再被误报；只有算法参数匹配 `EVP_sm4*` 时才要求 16 字节密钥。

白名单模式下无法静态证明的参数输出 `-UNPROVEN/MEDIUM`，不会把未知值直接当作安全。

## 4. 当前规则

### 4.1 常见密码算法

- OpenSSL EVP Cipher：`new -> init -> update* -> final -> free`；
- OpenSSL EVP Digest：禁止 MD5/SHA-1，检查初始化、更新、终结和释放；
- OpenSSL EVP DigestSign：独立于普通摘要状态机，检查签名顺序、二次哈希迹象和返回值；
- OpenSSL HMAC：密钥来源、摘要算法和生命周期；
- OpenSSL RSA Keygen：初始化、位数设置、密钥生成，RSA 不低于 2048 位；
- OpenSSL RSA Encrypt：要求 `init -> OAEP padding -> encrypt -> free`，禁止 PKCS#1 v1.5 加密填充；
- OpenSSL RAND：密钥场景使用 `RAND_priv_bytes`、禁止固定 `RAND_seed`、检查随机调用返回值；
- OpenSSL Low-level AES：密钥位数、密钥来源、CBC IV、禁止 ECB；
- mbedTLS AES：`init -> setkey -> crypt -> free`、密钥位数和 ECB；
- libsodium AEAD：ChaCha20-Poly1305/XChaCha20/AES-GCM 的 nonce 与密钥来源。

### 4.2 国密算法

- SM2：签名和验签 `init -> update* -> finish`，检查密钥对象；
- SM3：`init -> update* -> finish`；
- SM4：16 字节密钥、16 字节 CBC IV、安全来源、调用顺序和 ECB；
- SM9：签名、验签、加解密上下文的初始化、更新和完成；
- ZUC：初始化、密钥流/加密更新、完成，ZUC-128 密钥和 IV 均为 16 字节。

GmSSL 3.x 与 OpenSSL API 不兼容，因此规则分别维护，不把 OpenSSL 函数名伪装成 GmSSL。
实际项目若使用厂商 SDK，应按其真实头文件签名新增 `.ccrysl` 适配规则。

## 5. 系统执行流程

系统识别到 C/C++ 后：

1. `CppCryptoAnalysisService` 启动本目录 `analyzer.py`；
2. 按 `.ccrysl` 的 `LIBRARY` 与源码 include 过滤文件；
3. Joern 失败时 C/C++ 语义阶段标记 `FAILED`，不伪装为完整报告；
4. 成功后风险写入 `RiskAlarm`；
5. Markdown 报告附加图数量、规则数、INTRA/INTER 和别名传播统计；
6. C/C++ 不会错误进入 Python 或 Java CrySL/SAST。

WAR 只打包分析脚本、查询和规则；Joern 运行时复用外置
`python-analyzer/joern/joern-cli`，避免在 WAR 中复制数 GB 文件。

## 6. 命令行运行

```bat
python analyzer.py ^
  --project examples ^
  --output result.json ^
  --cpg-mode required ^
  --joern-home "E:\ideal\project\crypto\python-analyzer\joern\joern-cli" ^
  --cpg-work-dir .analysis-work\cpp-cpg ^
  --cpg-timeout 600
```

## 7. 中间结果

```text
cpp-findings.json                    最终结构化结果
joern-cpp-cpg/cpg.bin               C/C++ CPG
joern-cpp-cpg/cpp-protocol-facts.json  图事实
joern-cpp-cpg/joern-parse.log       c2cpg日志
joern-cpp-cpg/joern-cpp-protocol-query.log 查询日志
```

结果中的关键统计：

- `cpgStats.astEdgeCount/cfgEdgeCount/callEdgeCount/ddgEdgeCount`；
- `protocolStats.aliasResolutionCount`；
- `protocolStats.interproceduralDispatchCount`；
- `protocolStats.cpgBackedEventCount`；
- `protocolStats.intraFindingCount/interFindingCount`。

## 8. 验证

```bat
python -m unittest discover -s tests -v
```

当前自动化测试覆盖：

- 16 份 DSL 规则解析；
- OpenSSL 指针和结构体字段别名；
- 硬编码密钥与固定 IV；
- 调用顺序；
- 跨函数对象状态；
- GmSSL SM3 顺序；
- RSA 加密不会误归为 RSA 密钥生成；
- DigestSign 不会误归为普通摘要，并识别疑似二次哈希；
- 安全随机数、返回值检查与正确 OpenSSL 生命周期无告警。

回归样例 `tests/test_code/test_code.c` 的修正重点：

- AES-ECB、硬编码密钥分别映射到模式和密钥问题；ECB 的 `NULL IV` 不再误报；
- SM4-CBC 的 32 字节数组准确显示为“实际 32、期望 16”；
- RSA PKCS#1 v1.5 映射到 RSA 加密/OAEP 规则，不再出现 RSA Keygen 未完成；
- SM2 `EVP_DigestSign*` 使用独立状态机，不再出现 EVP Digest 未完成；
- `RAND_bytes(key, ...)`、固定 `RAND_seed` 和未检查返回值分别报告；
- `Init -> Update -> 再次 Init` 明确报告当前状态、实际事件和允许的下一事件。

真实 Joern 示例验证得到非零 AST、CFG、调用图和 DDG，并成功检测 `.c` 与 `.cpp`。

## 9. 当前边界

- 宏展开、条件编译结果依赖 c2cpg 能获取的头文件和编译环境；
- 函数指针、模板元编程、复杂虚调用可能无法确定唯一被调目标；
- 当前字段敏感覆盖直接结构体/对象字段，不完整支持容器元素、联合体重叠和指针算术；
- 路径采用保守合并，复杂条件和循环可能产生误报；
- 从 KMS/HSM、配置文件或厂商封装返回的材料可能输出 `UNPROVEN`，需要增加来源摘要或人工确认；
- 国密规则依据标准参数和 GmSSL 常见 API 轮廓，厂商 SDK 必须按真实函数签名扩展。
- `EVP_DigestSignFinal` 输出的 DER 与外部系统要求的裸 `r||s` 是否冲突，取决于系统间
  接口契约；如果源码没有固定长度、转换或下游消费证据，分析器不会凭注释臆造高置信告警。
- `EVP_DigestFinal_ex` 的 `out_len` 是输出参数，不是调用者传入的缓冲区容量；CPG 只能在
  可恢复数组大小时证明 `out` 容量，指针参数的真实容量仍需调用方契约或跨函数证据。
- 现代 OpenSSL 的默认 DRBG 会自动播种；把固定字节传给 `RAND_seed` 不等于“用固定种子
  重置整个 DRBG”，因此该项按中风险白名单问题报告为“没有提供有效熵/通常不需要”，
  不再声称它单独导致全部输出可预测。
