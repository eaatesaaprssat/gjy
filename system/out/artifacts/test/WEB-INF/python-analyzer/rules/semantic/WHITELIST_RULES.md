# Python 密码 API 白名单语义规则说明

## 1. 判定模型

本目录规则采用“可证明白名单”语义：

- `CONSTRAINT`（HIGH）：源码能够证明参数或调用顺序违反规则；
- `UNPROVEN`（默认 MEDIUM）：参数来自函数入参、KMS、自定义封装等，静态分析无法证明其长度、来源或允许值；
- 未知值不再自动当作安全值放行；规则可通过 `allowMissing` 明确允许库的安全默认值；
- 每条结果包含 `standardBasis`，用于区分国标、官方库接口和项目白名单策略。

规则依据分为三层，不能互相冒充：

1. **国标规范**：算法输入、输出、密钥、标识和协议流程；
2. **官方库接口**：Python 类、方法、默认参数、IV/nonce/tag 的接口范围；
3. **项目白名单策略**：例如只允许认证加密模式、口令派生最低迭代基线、私钥加密存储。

## 2. 国密规则映射

### SM3

- 标准：GB/T 32905-2016；
- 可执行顺序：`Sm3() -> update* -> digest/hexdigest`，完成后复用必须 `reset`；
- 参数：累计消息长度必须小于 `2^64` 比特；输出由算法固定为 256 比特；
- 实现：`gmssl_sm3.protocol.json` 的 `totalArgumentMaxLength` 累计各次 `update` 的静态可知长度。

### SM4

- 标准：GB/T 32907-2016 规定密钥和分组均为 128 比特（16 字节）；
- `Sm4`：`Sm4(key, mode) -> encrypt(block)`，key 和 block 均必须 16 字节；
- `Sm4Cbc/Sm4Ctr/Sm4Gcm` 的 IV、tag 和 `finish` 要求来自 GmSSL-Python 工作模式接口，不宣称来自 GB/T 32907；
- CBC/CTR 仅提供保密性，项目策略要求另加独立 HMAC-SM3；GCM 必须执行 `finish` 完成标签生成/验证；
- py-gmssl `CryptSM4` 保留兼容规则，但 ECB 由项目白名单禁止。

### ZUC、128-EEA3、128-EIA3

- GB/T 33133.2-2021：CK=128 比特、IV=128 比特，`LENGTH` 为 32 比特长度字段，输出与输入同为 `LENGTH` 比特；
- GB/T 33133.3-2021：IK=128 比特、IV=128 比特，输出 MAC 固定 32 比特；
- LTE 参数：COUNT 为 32 比特，BEARER 为 5 比特，DIRECTION 为 0/1；
- GmSSL-Python 只提供 `Zuc(key,iv) -> update -> finish`，当前不提供 EEA3/EIA3；
- `zuc_eea3_standard_profile` 与 `zuc_eia3_standard_profile` 是本系统的兼容接口规范，匹配 `eea3/zuc_eea3`、`eia3/zuc_eia3`，形参顺序固定为 `(key,count,bearer,direction,length,data)`。其他第三方签名必须单独增加适配规则，不能盲套位置参数。

### SM2

- 标准：GB/T 35276-2017；
- 私钥为 256 比特范围内合法整数；公钥格式为 `04 || X || Y`，X、Y 各 256 比特；
- 签名预处理：`Z=SM3(ENTL||ID||曲线参数||公钥)`，`H=SM3(Z||M)`；默认 ID 为 `1234567812345678`；ID 不能为空，受 16 比特 ENTL 限制不超过 8191 字节；
- `Sm2Key()` 必须先 `generate_key` 或导入；公钥对象仅允许加密/验签，私钥对象才允许解密/签名；
- `Sm2Signature(key,id,DO_SIGN) -> update+ -> sign`；`DO_VERIFY -> update+ -> verify`，模式错配会报 ORDER；
- `Sm2Key.sign/verify` 是底层摘要接口，摘要必须为 32 字节；普通消息优先使用 `Sm2Signature`；
- py-gmssl `CryptSM2` 单独建模，避免与 GmSSL-Python 对象生命周期混合。

### SM9

- 标准：GB/T 41389-2022；
- 签名主私钥与加密主私钥必须随机产生且位于 `[1,N)`，两个密钥体系不得混用；
- 用户签名私钥使用 `hid=1`，用户加密私钥使用 `hid=3`；GmSSL-Python 在库内部完成 hid 处理；
- 加密：加密主公钥和接收方 ID；解密：对应 ID 的用户加密私钥；
- 签名：用户签名私钥；验签：签名主公钥、签名者 ID、消息和签名；
- 规则拆分为 `Sm9EncMasterKey`、`Sm9EncKey`、`Sm9SignMasterKey`、`Sm9SignKey`、`Sm9Signature` 五类对象，公钥导入状态不能调用 `extract_key`；
- GmSSL-Python 未暴露 SM9 密钥交换接口，因此本次不虚构可执行 API 规则；标准流程保留在规则依据中，待接入真实库后实现适配。

## 3. cryptography 与 PyCryptodome 白名单

- cryptography：AESGCM、AESCCM、ChaCha20Poly1305 分开建模，避免把 ChaCha 的 32 字节密钥错误放宽为 AES 的 16/24/32 字节；
- PyCryptodome AES：只允许 GCM/EAX/CCM/SIV/OCB 认证模式；GCM 显式 nonce 白名单为 12 字节，CCM 为 7..13 字节，OCB 为 1..15 字节；省略 nonce 时接受库的安全随机默认值；
- AEAD：加密 nonce 必须安全生成且不得复用；解密必须执行带标签验证的 API；
- RSA：生成密钥至少 2048 位，公钥指数 65537；加密使用 OAEP，签名哈希使用 SHA-256 及以上白名单；
- EC：只允许不低于 256 位的白名单曲线；签名哈希只允许 SHA-2/SHA-3；
- HMAC/HKDF/PBKDF2：哈希从“禁止 MD5/SHA-1”改为“必须证明属于 SHA-256 及以上白名单”；
- 私钥序列化：要求 `BestAvailableEncryption`；公钥导出不再错误要求口令；
- DES/3DES/RC2/RC4/Blowfish/CAST 和 RSA PKCS#1 v1.5 加密由项目白名单禁止。
- 必要调用顺序并不限于国密：cryptography 的 Hash/HMAC/CMAC/CipherContext、
  PyCryptodome 的 Hash/HMAC/CMAC/AEAD 和签名对象均使用 `ORDER` 状态机，完成
  `finalize/digest/verify` 后继续 `update` 会报告顺序错误。
- Python `ssl`：`python_ssl_protocol.protocol.json` 检查 `ssl.wrap_socket` 与
  `ssl.SSLContext` 的协议选择，禁止 SSLv2、SSLv3、TLS 1.0 和 TLS 1.1；依据为
  Python 官方 `ssl` 文档，不标记为国标要求。

PBKDF2 的 600000 次、RSA 2048 位、盐至少 16 字节等属于**项目安全基线**，不是上述国标对 SM2/SM3/SM4/SM9/ZUC 的要求。部署时可以按组织策略版本化调整。

## 4. 引擎实现位置

- `semantic_protocol.py::_match_event`：API/方法匹配、返回对象类型限定和模式条件；
- `semantic_protocol.py::_apply_event`：有限状态机执行，产生 INTRA/INTER 顺序问题；
- `semantic_protocol.py::_check_constraint`：长度、范围、允许集合、安全随机源、不可复用和累计长度；
- `semantic_protocol.py::_event_condition`：按 `DO_SIGN/DO_VERIFY` 或工作模式选择不同状态机分支；
- `semantic_protocol.py::_check_requires`：在事件点查询由其他对象生成且尚未撤销的谓词；
- `semantic_protocol.py::_apply_predicate_effects`：执行 `ENSURES` 生成和 `NEGATES` 撤销；
- `semantic_protocol.py::_capture_event_bindings`：把事件实参绑定到规则变量，使谓词能够引用具体对象；
- `semantic_protocol.py::_reference_for_expr`：把 `obj.field` 解析到具体宿主对象的字段槽；
- `semantic_protocol.py::_resolve_frame_value`：从字段值表恢复常量、密钥参数和协议选择；
- `semantic_protocol.py::_allocation_context`：把宿主实例加入字段中密码对象的分配标识；
- `semantic_protocol.py::load_semantic_rules`：默认启用 `WHITELIST`，加载来源元数据；
- `tests/test_semantic_protocol.py`：白名单未知参数、ORDER、SM2/SM9 跨对象谓词、NEGATES 撤销、
  SM4 分组长度、EEA3 参数、字段值传播、字段对象顺序和实例隔离测试。

## 5. CrySL 谓词适配

- `ORDER`：每个抽象对象一台有限状态机；不允许的事件产生 `-ORDER`；
- `REQUIRES`：指定事件执行时，谓词仓库中必须存在名称和对象参数均匹配的事实；
- `ENSURES`：只有本次事件的顺序合法、参数约束成立且所有前置谓词成立时才生成；
- `NEGATES`：指定事件后删除匹配事实，并保留撤销记录用于解释后续失败；
- `after`：对应 CrySL 的 `after event`，允许谓词在进入最终状态前生成；未写 `after/state` 时默认在进入接受状态时触发；
- `_`/通配语义：JSON 中用 `"*"` 匹配同名谓词的任意对应参数。

当前已执行化的组合包括：SM2 密钥到签名/验签、SM9 签名主密钥到用户签名私钥再到签名、
SM9 加密主公钥到加密、SM9 用户加密私钥到解密，以及 SM3/SM2/SM9 上下文重置后的谓词撤销。

## 6. 不能由纯静态规则完全证明的事项

- KMS/HSM 返回密钥的真实长度和随机性；
- nonce 在多进程、数据库和长期运行中的全局唯一性；
- SM2/SM9 私钥数值是否处于标准规定群阶范围（库生成时由库保证，外部导入需运行时校验）；
- 解密异常是否在所有上层路径都被正确拒绝；
- 动态反射、`eval`、monkey patch 和第三方库自定义包装。

这些情况在白名单模式下报告 `UNPROVEN`，不是“确认存在漏洞”，而是“缺少足够静态证据，需要人工或运行时证据”。
