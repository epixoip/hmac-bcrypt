#pragma once

#include <sys/random.h>
#include <openssl/hmac.h>
#include <openssl/sha.h>

#include "util.h"
#include "bcrypt.h"
#include "hmac-sha512.h"

#define BCRYPT_ID           "$2a$"
#define BCRYPT_PEPPER       "hmac_bcrypt"
#define BCRYPT_COST         13
#define BCRYPT_SALT_SZ      16
#define BCRYPT_ENC_SALT_SZ  22
#define BCRYPT_ENC_SETT_SZ  30
#define BCRYPT_SZ           61
#define BCRYPT_HMAC_SZ      116

char *hmac_bcrypt_hash(char *password, char *settings, char *pepper) {
    char salt[BCRYPT_ENC_SALT_SZ + 1] = { 0 };
    int  has_salt = 0;
    int  cost = 0;

    if (settings) {
        const char *p1 = strchr(settings, '$');
        if (p1) {
            const char *p2 = strchr(p1 + 1, '$');
            if (p2) {
                cost = atoi(p2 + 1);
                const char *p3 = strchr(p2 + 1, '$');
                if (p3) {
                    const char *salt_start = p3 + 1;
                    size_t salt_tok_len = strcspn(salt_start, "$");
                    if (salt_tok_len >= BCRYPT_ENC_SALT_SZ) {
                        memcpy(salt, salt_start, BCRYPT_ENC_SALT_SZ);
                        salt[BCRYPT_ENC_SALT_SZ] = '\0';
                        has_salt = 1;
                    }
                }
            }
        }
    }

    if (!cost) {
        cost = BCRYPT_COST;
    }

    if (!has_salt) {
        char salt_raw[BCRYPT_SALT_SZ] = { 0 };
        getrandom(&salt_raw, BCRYPT_SALT_SZ, 0);

        BF_encode(
            salt,
            (const BF_word *) salt_raw,
            BCRYPT_SALT_SZ
        );
        salt[BCRYPT_ENC_SALT_SZ] = '\0';
    }

    if (!pepper) {
        pepper = BCRYPT_PEPPER;
    }

    char setting_str[BCRYPT_ENC_SETT_SZ + 1] = { 0 };
    snprintf(
        setting_str,
        BCRYPT_ENC_SETT_SZ,
        "%s%02d$%s",
        BCRYPT_ID,
        cost,
        salt
    );

    size_t pepper_len = strlen(pepper);
    char pre_hash[SHA512_B64_SZ + 1];
    hmac_sha512_base64_buf(pepper, pepper_len, password, strlen(password), pre_hash);

    char mid_hash[BCRYPT_SZ] = { 0 };
    BF_crypt(pre_hash, setting_str, mid_hash, BCRYPT_SZ, 16);

    char post_hash[SHA512_B64_SZ + 1];
    hmac_sha512_base64_buf(pepper, pepper_len, mid_hash, strlen(mid_hash), post_hash);

    char *final = (char *) calloc(BCRYPT_HMAC_SZ + 1, sizeof(char));
    size_t setting_len = strlen(setting_str);
    size_t post_len = strlen(post_hash);
    size_t max_copy = BCRYPT_HMAC_SZ - 1;
    if (setting_len > max_copy) {
        setting_len = max_copy;
    }
    memcpy(final, setting_str, setting_len);
    size_t rem = max_copy - setting_len;
    if (post_len > rem) {
        post_len = rem;
    }
    memcpy(final + setting_len, post_hash, post_len);
    final[setting_len + post_len] = '\0';

    return final;
}

int hmac_bcrypt_verify(char *password, char *valid, char *pepper) {
    if (!pepper) {
        pepper = BCRYPT_PEPPER;
    }

    char *a = hmac_bcrypt_hash(password, valid, pepper);
    char *b = valid;

    size_t a_len = strlen(a);
    size_t b_len = strlen(b);

    size_t diff = a_len ^ b_len;
    size_t min_len = a_len < b_len ? a_len : b_len;

    for (size_t i = 0; i < min_len; i++) {
        diff |= (unsigned char) a[i] ^ (unsigned char) b[i];
    }

    free(a);

    return diff == 0;
}
