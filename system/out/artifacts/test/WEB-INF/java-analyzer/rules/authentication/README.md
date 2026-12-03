# Java 身份鉴别规则

规则覆盖Spring Security口令验证、JWT签名验证、X.509证书和OTP。创建Session、Token或写入
安全上下文前必须有验证器；否则报告鉴别链不完整。验证强度和因素数低于策略时报告弱认证。

规则还检查字符串明文比较口令、JWT允许none或跳过签名。MFA场景把成功事件的
`minimumFactors`设为2，并登记项目实际的OTP、证书或硬件令牌验证API。
