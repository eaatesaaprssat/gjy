# Python 身份鉴别规则

规则识别Django/Flask/FastAPI、JWT、bcrypt/Argon2、证书和OTP验证。创建Session、登录状态或
Token之前必须有验证事件，且`strength`和不同`factor`数量达到成功事件的最低要求。

当前还直接检测口令明文比较、JWT不验签。高风险业务需要MFA时，把相应`SUCCESS`的
`minimumFactors`改为2，并加入项目使用的OTP/证书验证API。

`jwt_validation.flow.json`进一步检查`verify_signature=False`、`verify=False`、none算法、
未显式固定算法白名单，以及关闭`exp/aud/iss/nbf/iat`校验。规则依据RFC 8725，不能把
Token头中的`alg`直接作为可信算法选择。
