# C/C++ 身份鉴别规则

规则覆盖PAM、crypt/口令哈希、JWT、X.509证书和OTP验证，并要求Session或Token建立点之前
存在足够强度的验证。`strength`表示鉴别方式强度，`factor`区分知识、持有物和证书因素。

业务使用自研会话或鉴权函数时，在`VERIFIERS`和`SUCCESS`中添加函数名；需要双因素时将
成功事件的`minimumFactors`设为2。

`jwt_validation.flow.json`覆盖libjwt、jwt-cpp、l8w8jwt和cjose中的none算法、空验证密钥、
关闭签名或Claims校验，并要求使用固定算法与可信密钥。
