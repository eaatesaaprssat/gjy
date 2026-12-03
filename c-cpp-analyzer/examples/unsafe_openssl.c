#include <openssl/evp.h>
#include <string.h>

static const unsigned char fixed_key[16] = "0123456789abcdef";
static const unsigned char fixed_iv[16] = "0000000000000000";

void encrypt_bad(const unsigned char *input, int input_len,
                 unsigned char *output, int *output_len) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    EVP_EncryptUpdate(ctx, output, output_len, input, input_len);
    EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, fixed_key, fixed_iv);
    EVP_EncryptFinal_ex(ctx, output + *output_len, output_len);
    EVP_CIPHER_CTX_free(ctx);
}

int main(void) {
    unsigned char in[16] = {0};
    unsigned char out[32] = {0};
    int out_len = 0;
    encrypt_bad(in, 16, out, &out_len);
    return 0;
}
