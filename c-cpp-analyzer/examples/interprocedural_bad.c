#include <openssl/evp.h>

static void consume(EVP_CIPHER_CTX *ctx, unsigned char *out, int *out_len) {
    EVP_EncryptUpdate(ctx, out, out_len, (const unsigned char *)"data", 4);
}

int main(void) {
    unsigned char output[32];
    int output_len = 0;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    consume(ctx, output, &output_len);
    EVP_CIPHER_CTX_free(ctx);
    return 0;
}
