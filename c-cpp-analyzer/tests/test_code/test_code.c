#include <openssl/evp.h>
#include <openssl/aes.h>
#include <openssl/rsa.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/err.h>
#include <string.h>
#include <stdio.h>

/* ============================================================
 * 错误示范 1：AES-ECB + 硬编码密钥
 * 误用类型：加密模式（ECB）+ 密钥（硬编码）
 * ============================================================ */
int bad_aes_ecb(const unsigned char *pt, int pt_len,
                unsigned char *ct, int *ct_len)
{
    /* 硬编码密钥，且直接以字符串形式使用，未从安全存储加载 */
    unsigned char key[16] = "0123456789abcdef";   /* 误用：硬编码密钥 */

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;

    /* 误用：ECB 模式，相同明文块产生相同密文块，模式完全暴露 */
    EVP_EncryptInit_ex(ctx, EVP_aes_128_ecb(), NULL, key, NULL);  /* 误用：ECB */

    int len = 0;
    EVP_EncryptUpdate(ctx, ct, &len, pt, pt_len);
    *ct_len = len;
    EVP_EncryptFinal_ex(ctx, ct + len, &len);
    *ct_len += len;

    EVP_CIPHER_CTX_free(ctx);
    return 0;
}

/* ============================================================
 * 错误示范 2：SM4-CBC + 固定 IV + 密钥自动截断 + 返回值不检查
 * 误用类型：IV（固定/可预测）+ 密钥（长度误用）+ 调用健壮性
 * ============================================================ */
int bad_sm4_cbc_fixed_iv(const unsigned char *pt, int pt_len,
                         unsigned char *ct, int *ct_len)
{
    /* 误用：IV 完全固定，同一密钥下密文可复现、可预测 */
    unsigned char iv[16] = "1234567890123456";    /* 误用：固定 IV */
    /* 误用：传入 32 字节密钥，OpenSSL 3.x 会静默截断为前 16 字节，不报错 */
    unsigned char key[32] = "this_is_a_32_byte_key_but_sm4_uses_16_bytes";  /* 误用：密钥长度 */

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;

    /* 误用：EVP 函数返回值完全不检查，初始化失败也会继续往下走 */
    EVP_EncryptInit_ex(ctx, EVP_sm4_cbc(), NULL, key, iv);  /* 误用：不检查返回值 */

    int len = 0;
    EVP_EncryptUpdate(ctx, ct, &len, pt, pt_len);
    *ct_len = len;

    /* 误用：如果这里“忘记”调用 Final，ctx 内部 buf 残留，后续复用时状态污染 */
    EVP_EncryptFinal_ex(ctx, ct + len, &len);  /* 本行若被注释掉，即为坑 11：残留状态 */
    *ct_len += len;

    EVP_CIPHER_CTX_free(ctx);
    return 0;
}

/* ============================================================
 * 错误示范 3：RSA 公钥加密 + PKCS#1 v1.5 填充
 * 误用类型：RSA 填充模式（易受 Bleichenbacher 攻击）+ 硬编码公钥
 * ============================================================ */
int bad_rsa_pkcs1(const unsigned char *pt, int pt_len,
                  unsigned char *ct, int *ct_len)
{
    /* 误用：公钥直接硬编码在代码中 */
    const char *pub_pem =
        "-----BEGIN PUBLIC KEY-----\n"
        "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA...\n"  /* 误用：硬编码公钥 */
        "-----END PUBLIC KEY-----\n";

    BIO *bio = BIO_new_mem_buf(pub_pem, -1);
    EVP_PKEY *pkey = PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL);
    BIO_free(bio);
    if (!pkey) return -1;

    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new(pkey, NULL);
    EVP_PKEY_encrypt_init(pctx);

    /* 误用：选择 PKCS#1 v1.5 填充，而非 OAEP */
    EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PADDING);  /* 误用：PKCS1 v1.5 */

    size_t outlen = 0;
    EVP_PKEY_encrypt(pctx, NULL, &outlen, pt, pt_len);
    *ct_len = (int)outlen;
    EVP_PKEY_encrypt(pctx, ct, &outlen, pt, pt_len);

    EVP_PKEY_CTX_free(pctx);
    EVP_PKEY_free(pkey);
    return 0;
}

/* ============================================================
 * 错误示范 4：SM2 签名——DER / r||s 格式混淆 + DigestSign 误用
 * 误用类型：SM2 签名格式（下游期望 r||s，却给 DER）+ 哈希/签名调用混淆
 * ============================================================ */
int bad_sm2_sign(const unsigned char *msg, int msg_len,
                 EVP_PKEY *sm2_key, unsigned char *sig, size_t *sig_len)
{
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();

    /* 误用：EVP_DigestSign 会自动做 SM3 哈希，输出 DER 编码的签名。
     * 如果下游国密验签接口期望 64 字节裸 r||s，这里直接输出 DER 会导致长度不匹配。 */
    EVP_DigestSignInit(mctx, NULL, EVP_sm3(), NULL, sm2_key);  /* 自动 SM3，DER 输出 */
    EVP_DigestSignUpdate(mctx, msg, msg_len);
    *sig_len = 256;
    EVP_DigestSignFinal(mctx, sig, sig_len);  /* 误用：输出 DER，未转 r||s */

    EVP_MD_CTX_free(mctx);
    return 0;
}

/* 错误示范 4b：如果调用者已经手动算好 SM3 摘要，却仍然使用 EVP_DigestSign，
 * 会导致“对摘要再做一次 SM3”，签名结果与预期完全不同。 */
int bad_sm2_sign_on_digest(const unsigned char *digest, int digest_len,
                           EVP_PKEY *sm2_key, unsigned char *sig, size_t *sig_len)
{
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();

    /* 误用：传入的已经是 SM3 摘要，但 EVP_DigestSign 会再哈希一次 */
    EVP_DigestSignInit(mctx, NULL, EVP_sm3(), NULL, sm2_key);  /* 误用：对摘要再哈希 */
    EVP_DigestSignUpdate(mctx, digest, digest_len);
    *sig_len = 256;
    EVP_DigestSignFinal(mctx, sig, sig_len);

    EVP_MD_CTX_free(mctx);
    return 0;
}

/* ============================================================
 * 错误示范 5：随机数——RAND_bytes 用于密钥生成 + 不检查返回值 + 固定种子
 * 误用类型：随机值（密钥场景应使用 RAND_priv_bytes；固定种子破坏不可预测性）
 * ============================================================ */
int bad_random_key(unsigned char *key, int key_len)
{
    /* 误用：密钥生成应使用 RAND_priv_bytes，RAND_bytes 可能被换出到 swap，安全性降档 */
    RAND_bytes(key, key_len);  /* 误用：密钥场景使用 RAND_bytes */

    /* 误用：强行用固定种子“确保可复现”，彻底破坏随机性 */
    unsigned char seed[16] = "fixed_seed_value";  /* 误用：固定种子 */
    RAND_seed(seed, sizeof(seed));  /* 严重误用：固定种子使随机数可预测 */

    /* 误用：不检查 RAND_bytes 返回值，失败时 key 可能为零或未初始化 */
    return 0;
}

/* ============================================================
 * 错误示范 6：EVP 调用顺序——复用未清理的 ctx / 缺少 Final
 * 误用类型：调用顺序（状态机污染）
 * ============================================================ */
int bad_evp_reuse(const unsigned char *pt1, int len1,
                  const unsigned char *pt2, int len2,
                  unsigned char *ct1, unsigned char *ct2)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    unsigned char key1[16] = "aaaaaaaaaaaaaaaa";
    unsigned char iv1[16] = "bbbbbbbbbbbbbbbb";
    unsigned char key2[16] = "cccccccccccccccc";
    unsigned char iv2[16] = "dddddddddddddddd";
    int out1 = 0, out2 = 0;

    /* 第一轮：只 Init + Update，故意不调用 Final */
    EVP_EncryptInit_ex(ctx, EVP_sm4_cbc(), NULL, key1, iv1);
    EVP_EncryptUpdate(ctx, ct1, &out1, pt1, len1);
    /* 误用：没有 EVP_EncryptFinal_ex(ctx, ...)，ctx 的 buf_len 残留 */

    /* 第二轮：直接复用同一个 ctx，内部残留状态会污染第二轮输出 */
    EVP_EncryptInit_ex(ctx, EVP_sm4_cbc(), NULL, key2, iv2);  /* 误用：复用未 Final 的 ctx */
    EVP_EncryptUpdate(ctx, ct2, &out2, pt2, len2);

    EVP_CIPHER_CTX_free(ctx);
    return 0;
}

/* ============================================================
 * 错误示范 7：SM3 使用——未检查返回值 + 输出缓冲区长度误用
 * （SM3 本身作为哈希不存在“IV 误用”，但低层三步式调用容易漏掉 Init 或 Final）
 * ============================================================ */
void bad_sm3(const unsigned char *data, size_t data_len,
             unsigned char *out, unsigned int *out_len)
{
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();

    /* 误用：不检查 EVP_DigestInit_ex 的返回值，SM3 不可用时继续执行 */
    EVP_DigestInit_ex(mctx, EVP_sm3(), NULL);  /* 误用：不检查返回值 */

    EVP_DigestUpdate(mctx, data, data_len);

    /* 误用：out_len 未初始化为缓冲区容量，若实现失败可能写入超界 */
    EVP_DigestFinal_ex(mctx, out, out_len);  /* 误用：未约束输出长度 */

    EVP_MD_CTX_free(mctx);
    /* 误用：没有检查任何 EVP 返回值，失败时 out 内容未定义 */
}