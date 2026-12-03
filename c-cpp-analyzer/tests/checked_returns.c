#include <openssl/evp.h>
#include <openssl/rand.h>

int checked_cipher(const unsigned char *in, int in_len, unsigned char *out) {
    unsigned char key[32];
    unsigned char iv[12];
    int out_len = 0;
    int tail = 0;
    if (RAND_priv_bytes(key, sizeof(key)) != 1) return -1;
    if (RAND_bytes(iv, sizeof(iv)) != 1) return -1;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv) != 1) return -1;
    if (EVP_EncryptUpdate(ctx, out, &out_len, in, in_len) != 1) return -1;
    if (EVP_EncryptFinal_ex(ctx, out + out_len, &tail) != 1) return -1;
    EVP_CIPHER_CTX_free(ctx);
    return out_len + tail;
}
