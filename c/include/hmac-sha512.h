
#pragma once

#include <openssl/evp.h>

#define SHA512_SZ     64
#define SHA512_B64_SZ 88

static inline void base64_encode_buf(const unsigned char *input, int len, char *output) {
    int output_len = 4 * ((len + 2) / 3);

    EVP_EncodeBlock((unsigned char *) output, input, len);
    output[output_len] = '\0';

    for (int i = output_len - 2; i < output_len; i++) {
        if (output[i] == '=') {
            output[i] = '\0';
        }
    }
}

char *base64_encode(const unsigned char *input, int len) {
    int   output_len = 4 * ((len + 2) / 3);
    char *output     = (char *) calloc(output_len + 1, sizeof(char));

    base64_encode_buf(input, len, output);

    return output;
}

static inline void hmac_sha512_base64_buf(
    const char *key,
    size_t key_len,
    const char *data,
    size_t data_len,
    char output[SHA512_B64_SZ + 1]
) {
    unsigned char hash_raw[SHA512_SZ];

    HMAC(
        EVP_sha512(),
        (const void *) key,
        (int) key_len,
        (const unsigned char *) data,
        data_len,
        hash_raw,
        NULL
    );

    base64_encode_buf(hash_raw, SHA512_SZ, output);
}

char *hmac_sha512_base64(const char *key, const char *data) {
    char *output = (char *) calloc(SHA512_B64_SZ + 1, sizeof(char));

    hmac_sha512_base64_buf(key, strlen(key), data, strlen(data), output);

    return output;
}
