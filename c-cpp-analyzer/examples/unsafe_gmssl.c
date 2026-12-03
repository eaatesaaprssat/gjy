#include <gmssl/sm3.h>
#include <gmssl/sm4.h>

static const unsigned char sm4_key[16] = "1234567890abcdef";
static const unsigned char sm4_iv[16] = "0000000000000000";

void commercial_bad(const unsigned char *input, unsigned char *output) {
    SM3_CTX sm3_ctx;
    unsigned char dgst[32];
    sm3_update(&sm3_ctx, input, 16);
    sm3_init(&sm3_ctx);
    sm3_finish(&sm3_ctx, dgst);

    SM4_KEY key;
    sm4_set_encrypt_key(&key, sm4_key);
    sm4_cbc_encrypt(&key, sm4_iv, input, 16, output);
}
