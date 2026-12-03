#include <stdio.h>
#include <curl/curl.h>
#include <openssl/ssl.h>
#include <ldap.h>
#include <jwt.h>

void store_and_send(const char *password) {
    FILE *output = fopen("users.txt", "a");
    fwrite(password, 1, 16, output);
    fprintf(output, "%s", password);
    curl_easy_setopt(NULL, CURLOPT_URL, "http://example.test/login");
    curl_easy_setopt(NULL, CURLOPT_SSL_VERIFYPEER, 0L);
    SSL_CTX *ctx = SSL_CTX_new(TLSv1_method());
    LDAP *ldap = NULL;
    ldap_initialize(&ldap, "ldap://directory.example.test");
    ldap_simple_bind_s(ldap, "", "");
    jwt_t *jwt = NULL;
    jwt_decode(&jwt, "token", NULL, 0);
}
