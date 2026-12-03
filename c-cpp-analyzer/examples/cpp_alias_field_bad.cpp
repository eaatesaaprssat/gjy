#include <openssl/evp.h>

struct CipherHolder {
    EVP_CIPHER_CTX *context;
};

static const unsigned char key_bytes[16] = "0123456789abcdef";
static const unsigned char iv_bytes[16] = "0000000000000000";

void cpp_field_bad(unsigned char *output, int *output_len) {
    CipherHolder holder{};
    holder.context = EVP_CIPHER_CTX_new();
    EVP_CIPHER_CTX *alias = holder.context;
    EVP_EncryptUpdate(alias, output, output_len,
                      reinterpret_cast<const unsigned char *>("data"), 4);
    EVP_EncryptInit_ex(alias, EVP_aes_128_cbc(), nullptr, key_bytes, iv_bytes);
    EVP_EncryptFinal_ex(alias, output + *output_len, output_len);
    EVP_CIPHER_CTX_free(alias);
}
