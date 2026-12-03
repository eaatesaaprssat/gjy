# 国密 CrySL 规则与国家标准映射

本目录面向 Bouncy Castle 1.85 与 Hutool Crypto 5.8.48。规则只把国家标准中能够由当前 CrySL/Soot 静态分析可靠表达的要求设为硬约束；无法可靠表达的要求不会伪装成“已检测”。

## 标准依据

- GB/T 32905-2016《信息安全技术 SM3 密码杂凑算法》
- GB/T 32907-2016《信息安全技术 SM4 分组密码算法》
- GB/T 33133.2-2021《信息安全技术 祖冲之序列密码算法 第2部分：保密性算法》
- GB/T 33133.3-2021《信息安全技术 祖冲之序列密码算法 第3部分：完整性算法》
- GB/T 35275-2017《信息安全技术 SM2 密码算法加密签名消息语法规范》
- GB/T 35276-2017《信息安全技术 SM2 密码算法使用规范》
- GB/T 41389-2022《信息安全技术 SM9 密码算法使用规范》

## 已落实的硬约束

### SM3

- 输入消息经完整 update/doFinal 流程处理。
- 杂凑值固定为 256 bit，即 32 字节。
- SM2 使用的摘要实现必须为 SM3。

### SM4

- 分组长度为 128 bit；低层 `SM4Engine.processBlock` 的输入、输出至少各保留 16 字节。
- 原始密钥固定为 128 bit，即 16 字节；8、24、32 字节均不合规。
- Hutool 所有显式 `byte[]` 密钥构造器均纳入长度检查。
- 未显式提供密钥的 Hutool 构造方式由库生成密钥，GB/T 32907-2016 本身并未禁止，因此规则允许这类构造；其内部密钥长度无法由调用点直接取值。
- GB/T 32907-2016 只规定分组算法本身，不规定 CBC/GCM 等工作模式和 IV 长度，因此本规则不把“12～16 字节 IV”错误地声称为该标准要求。

### ZUC 保密性与完整性

- GB/T 33133.2-2021：CK 固定 128 bit，IV 固定 128 bit。
- GB/T 33133.3-2021：IK 固定 128 bit，IV 固定 128 bit，MAC 固定 32 bit。
- `KeyParameter` 和 `ParametersWithIV` 分别固定为 16 字节，不再接受 16～32 和 16～25 的宽泛范围。
- ZUC-256 不属于上述两份标准的算法范围；Bouncy Castle 的 `Zuc256Engine` 和 `Zuc256Mac` 构造器被标记为禁止。
- Hutool `ZUC_256` 的标准参数为 32 字节密钥和 25 字节 IV，会同时违反本目录的 16 字节 CK/IK 与 IV 约束。

### SM2

- 私钥和公钥坐标的标准长度均为 256 bit；密钥材料必须遵循 SM2 曲线参数。
- 加密杂凑值必须使用 SM3，HASH 长度为 256 bit。
- Bouncy Castle 默认 `SM2Engine()` 和仅传摘要的构造器默认采用 C1-C2-C3，和 GB/T 35276-2017 的 X、Y、HASH、CipherText（C1-C3-C2）顺序不一致，因此被禁止；应显式使用 `SM2Engine.Mode.C1C3C2`。
- Hutool 默认使用 C1-C3-C2；`setMode(...)` 的枚举实参当前无法由 CrySL 值提取器稳定解析，因此规则允许调用但要求在报告审查中人工确认仍为 `C1C3C2`。
- 签名必须使用 ASN.1 `SEQUENCE { R INTEGER, S INTEGER }`，因此禁止 Hutool plain encoding，并要求 Bouncy Castle 自定义编码为 `StandardDSAEncoding`。
- 显式用户 ID 长度必须大于 0，且受 16 bit ENTL 限制，最多 8191 字节；无特殊约定时标准默认 ID 为 16 字节 `1234567812345678`。
- 签名私钥必须配合安全随机数，验签必须使用公钥；调用顺序由 typestate 约束。
- GB/T 35275-2017 定义 ContentInfo、SignedData、SignerInfo、EnvelopedData、OID、证书与接收者信息等完整 ASN.1 消息结构。当前 Hutool `SM2` 与 Bouncy Castle `SM2Engine`/`SM2Signer` 暴露的是裸密码运算 API，不是上述消息容器 API；本目录只能检查其 SM3/SM2 原语及裸签名编码，不能宣称已经验证整个消息语法。

### SM9

- GB/T 41389-2022 规定主私钥为 `[1, N-1]` 内的 256 bit 整数、点坐标分量为 256 bit，并规定签名、加密、密钥封装等 ASN.1 格式。
- 当前运行库 `bcprov-jdk18on-1.85.jar` 与 `hutool-crypto-5.8.48.jar` 均不存在可绑定的 SM9 Java API。因此没有编造不存在的 `SPEC` 类，也不会宣称已经完成 SM9 API 检测。
- 后续引入具体 SM9 Java 实现后，应根据其真实类名、方法签名和编码方式新增规则。

## CrySL 无法单独证明的项目

- SM2 私钥整数是否严格位于 `[1, n-1]`、公钥点是否在指定曲线上。
- `SM2Engine.Mode` 枚举实参的具体常量（当前值提取器对枚举静态字段不精确）；规则通过禁止不合规默认构造器降低风险。
- ZUC IV 内部是否严格按 COUNT、BEARER、DIRECTION 位布局构造；CrySL 当前只能可靠检查数组长度和数据流来源。
- `SecretKey` 对象内部编码长度；直接传入 `byte[]` 的路径可以精确检查。
- ASN.1 字节流是否逐字段完全符合标准，需要额外的编码结构检查器，而不是仅靠 CrySL typestate。
- GB/T 35275-2017 的 SignedData、EnvelopedData、证书链、OID 和字段可选性需要面向 ASN.1/CMS 对象模型的专用规则或结果字节解析器。

## 验证方式

修改后的规则必须满足：

1. HeadlessJavaScanner 输出 `Found 20 rules`，且无 CrySL parser error。
2. 16 字节 SM4/ZUC-128 密钥与 16 字节 ZUC IV 不触发长度违规。
3. 8、24、32 字节 SM4/ZUC-128 密钥以及 8、25 字节 ZUC IV触发 `ConstraintError`。
4. `SM2Engine()`、plain SM2 signature、`Zuc256Engine`、`Zuc256Mac` 触发 `ForbiddenMethodError`。
