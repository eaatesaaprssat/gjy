import os
import random
import hashlib
import time
# 三个密码库
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding
from gmssl.sm4 import CryptSM4, SM4_ENCRYPT, SM4_DECRYPT
from gmssl.sm2 import CryptSM2
# ===================== 1. PyCryptodome 误用 =====================
# 【误用1：密钥硬编码】密钥直接写在源码中，代码泄露即密钥泄露
AES_HARD_KEY = b"weak_key_1234567"  # 16字节AES-128，但硬编码属于严重密钥管理错误
# 【误用2：IV全局固定】CBC/GCM模式IV必须每次加密唯一且不可预测，固定IV会泄露明文模式
FIXED_IV = b"0000000000000000"
def bad_pycryptodome_aes(plaintext: bytes) -> bytes:
    # 【误用3：弱密钥派生】直接MD5哈希密码当密钥，无盐、无迭代，极易被彩虹表破解
    password = b"user_password"
    weak_key = hashlib.md5(password).digest()  # 正确应使用 PBKDF2HMAC / scrypt / Argon2
    # 【误用4：随机值误用】用标准库 random 生成IV，可预测、不安全
    bad_iv = bytes([random.randint(0, 255) for _ in range(16)])  # 必须用 os.urandom(16)
    cipher_cbc = AES.new(AES_HARD_KEY, AES.MODE_CBC, bad_iv)
    # 【误用5：intra 库内调用顺序错误】先 finalize 再 update，顺序完全颠倒
    # 正确顺序：先多次 update 处理数据，最后调用 finalize
    ct = cipher_cbc.finalize()
    ct += cipher_cbc.update(pad(plaintext, AES.block_size))
    # 【误用6：无完整性校验】CBC模式只加密不认证，面临 Padding Oracle 攻击
    return bad_iv + ct
# ===================== 2. cryptography 库误用 =====================
def bad_cryptography_aes(plaintext: bytes) -> bytes:
    # 【误用7：密钥复用】同一个密钥同时用于加密和计算MAC，违反密钥分离原则
    key = AES_HARD_KEY
    # 【误用8：IV重复使用】同一密钥下多次加密复用同一个IV，CBC模式会泄露前一个明文块信息
    iv = FIXED_IV
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    encryptor = cipher.encryptor()
    padder = padding.PKCS7(128).padder()
    padded_data = padder.update(plaintext) + padder.finalize()
    # 【误用9：intra 调用顺序错误】finalize 之后再次调用 update，会抛异常或数据不完整
    ct = encryptor.finalize()
    ct += encryptor.update(padded_data)  # finalize 后加密器已关闭，不能再 update
    return iv + ct
# ===================== 3. gmssl 国密库误用 =====================
def bad_gmssl_sm4(plaintext: bytes) -> bytes:
    sm4 = CryptSM4()
    # 【误用10：SM4密钥硬编码】国密算法同样禁止硬编码对称密钥
    sm4_key = b"sm4_weak_key_1234"  # 16字节SM4密钥，硬编码错误
    sm4.set_key(sm4_key, SM4_ENCRYPT)
    # 【误用11：IV固定可预测】SM4-CBC模式IV必须随机且每次唯一
    sm4_iv = b"1234567887654321"
    # 【误用12：intra 调用顺序错误】先 final 再加密，数据处理不完整
    ct = sm4.crypt_final()
    ct += sm4.crypt_cbc(sm4_iv, plaintext)
    return sm4_iv + ct
def bad_gmssl_sm2_sign(private_key: str, msg: bytes) -> bytes:
    sm2 = CryptSM2(private_key=private_key, public_key="")
    # 【误用13：签名随机数k可预测/固定】SM2签名的k如果固定，两次签名即可推算出私钥（致命级误用）
    random.seed(time.time())  # 用时间做种子，可被攻击者枚举
    fixed_k = random.getrandbits(256)
    # 【误用14：intra 调用顺序错误】先对空消息签名，再传入真实消息，签名语义失效
    _ = sm2.sign(b"")
    sig = sm2.sign(msg)
    return sig
# ===================== 4. 跨库 inter 调用顺序/格式误用 =====================
def inter_library_misuse(plaintext: bytes):
    # 第一步：PyCryptodome 做 AES-GCM 加密
    # PyCryptodome GCM 约定：输出密文 + tag，nonce 单独管理，拼接顺序 iv + ciphertext + tag
    key = os.urandom(16)
    iv = os.urandom(12)
    cipher_pyc = AES.new(key, AES.MODE_GCM, nonce=iv)
    ciphertext, tag = cipher_pyc.encrypt_and_digest(plaintext)
    pyc_output = iv + ciphertext + tag
    # 第二步：错误地用 cryptography 解密
    # 【误用15：inter 跨库数据格式/顺序误用】字段读取顺序完全颠倒
    # 把末尾的 tag 当成 iv，开头的 iv 当成 tag，解密必然失败且破坏认证安全
    wrong_tag = pyc_output[:16]
    wrong_iv = pyc_output[-12:]
    wrong_ct = pyc_output[12:-16]
    cipher_crypto = Cipher(algorithms.AES(key), modes.GCM(wrong_iv, wrong_tag))
    decryptor = cipher_crypto.decryptor()
    # 【误用16：inter 调用顺序错误】先 finalize 再 update，且不验证标签就处理明文
    plain = decryptor.finalize()
    plain += decryptor.update(wrong_ct)
    # 【误用17：加密与MAC顺序错误】做成 MAC-then-encrypt，存在安全隐患
    # 安全标准是 Encrypt-then-MAC（先加密再算MAC）
    mac = hashlib.sha256(plaintext).digest()
    bad_combined = mac + ciphertext
    return plain

# ===================== 5. 新增：模式误用 + Field-Sensitive 类字段中转误用（和论文Listing5对齐） =====================
def mode_and_field_misuse(plaintext: bytes):
    # 【误用18：模式误用：强制使用AES-ECB】ECB无IV、无状态，相同明文块输出相同密文块，极易泄露明文结构
    # ECB不推荐在任何业务场景使用，属于经典密码模式误用
    key = os.urandom(16)
    cipher_ecb = AES.new(key, AES.MODE_ECB)
    ct_ecb = cipher_ecb.encrypt(pad(plaintext, AES.block_size))

    # 【误用19：Field-Sensitive 类字段中转误用（和论文示例完全同范式）】
    # 自定义包装类，把不安全密码参数存入实例成员字段 self.cipher_param
    # 静态分析工具如果是field-insensitive（域不敏感），无法追踪 self.cipher_param 的数据流，造成漏报
    class CipherParamWrapper:
        def __init__(self, param):
            self.cipher_param = param  # 将不安全参数存入对象字段

    # 不安全参数：固定弱IV
    unsafe_param = b"0000000000000000"
    wrapper_obj = CipherParamWrapper(unsafe_param)
    # 从对象字段读出，传给密码API的IV参数，数据流经过自定义类成员字段中转
    cipher_cbc = AES.new(key, AES.MODE_CBC, iv=wrapper_obj.cipher_param)
    ct_field = cipher_cbc.encrypt(pad(plaintext, AES.block_size))

    return ct_ecb, ct_field
