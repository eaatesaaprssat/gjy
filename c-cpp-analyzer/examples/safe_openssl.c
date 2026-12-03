#include <openssl/evp.h>
#include <openssl/rand.h>

int encrypt_good(const unsigned char *input, int input_len,
                 unsigned char *output, int *output_len) {
    unsigned char key[32];
    unsigned char iv[12];
    if (RAND_priv_bytes(key, sizeof(key)) != 1) return 0;
    if (RAND_bytes(iv, sizeof(iv)) != 1) return 0;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return 0;
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv) != 1) return 0;
    if (EVP_EncryptUpdate(ctx, output, output_len, input, input_len) != 1) return 0;
    if (EVP_EncryptFinal_ex(ctx, output + *output_len, output_len) != 1) return 0;
    EVP_CIPHER_CTX_free(ctx);
    return 1;
}
