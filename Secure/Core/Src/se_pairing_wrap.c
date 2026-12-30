/**
 * @file    se_pairing_wrap.c
 * @brief   PBKDF2 password KDF and AES-GCM wrap of the pairing key
 */
#include "se_pairing_wrap.h"
#include "se_owner.h"
#include "se_tropic_port.h"
#include <string.h>
#include <wolfssl/wolfcrypt/aes.h>
#include <wolfssl/wolfcrypt/memory.h>
#include <wolfssl/wolfcrypt/pwdbased.h>
#include <wolfssl/wolfcrypt/sha256.h>

#define SE_PAIRING_WRAP_VER 2u
#define SE_PAIRING_WRAP_KEY_LEN 32u

static const uint8_t k_aad[] = "SE_pairing_export_v2";

static lt_ret_t pairing_kdf(const uint8_t *pw, uint8_t pw_len, const uint8_t *salt,
                            uint8_t key[SE_PAIRING_WRAP_KEY_LEN])
{
    if (wc_PBKDF2(key, pw, (int)pw_len, salt, (int)SE_PAIRING_WRAP_SALT_LEN,
                  (int)SE_PAIRING_WRAP_ITERS, (int)SE_PAIRING_WRAP_KEY_LEN, WC_SHA256) != 0) {
        wc_ForceZero(key, SE_PAIRING_WRAP_KEY_LEN);
        return LT_CRYPTO_ERR;
    }
    return LT_OK;
}

lt_ret_t se_pairing_wrap(const uint8_t *pw, uint8_t pw_len, uint8_t slot,
                         const uint8_t priv[32], const uint8_t pub[32],
                         uint8_t *blob, uint16_t blob_cap, uint16_t *blob_len)
{
    uint8_t key[SE_PAIRING_WRAP_KEY_LEN];
    uint8_t plain[SE_PAIRING_WRAP_PLAIN_LEN];
    uint8_t *salt;
    uint8_t *nonce;
    uint8_t *ct;
    uint8_t *tag;
    Aes aes;
    lt_ret_t ret;
    int wret;

    if ((pw == NULL) || (se_owner_pw_ok(pw, pw_len) == 0) || (priv == NULL) || (pub == NULL) ||
        (blob == NULL) || (blob_len == NULL) || (slot < 1U) || (slot > 3U) ||
        (blob_cap < (uint16_t)SE_PAIRING_WRAP_BLOB_LEN)) {
        return LT_PARAM_ERR;
    }

    salt = blob + 1U;
    nonce = salt + SE_PAIRING_WRAP_SALT_LEN;
    ct = nonce + SE_PAIRING_WRAP_NONCE_LEN;
    tag = ct + SE_PAIRING_WRAP_PLAIN_LEN;

    blob[0] = SE_PAIRING_WRAP_VER;
    ret = se_tropic_port_nv_random(salt, SE_PAIRING_WRAP_SALT_LEN);
    if (ret == LT_OK) {
        ret = se_tropic_port_nv_random(nonce, SE_PAIRING_WRAP_NONCE_LEN);
    }
    if (ret != LT_OK) {
        wc_ForceZero(blob, SE_PAIRING_WRAP_BLOB_LEN);
        return ret;
    }
    ret = pairing_kdf(pw, pw_len, salt, key);
    if (ret != LT_OK) {
        wc_ForceZero(blob, SE_PAIRING_WRAP_BLOB_LEN);
        return ret;
    }

    plain[0] = slot;
    (void)memcpy(plain + 1U, priv, 32U);
    (void)memcpy(plain + 33U, pub, 32U);

    wret = wc_AesInit(&aes, NULL, INVALID_DEVID);
    if (wret == 0) {
        wret = wc_AesGcmSetKey(&aes, key, SE_PAIRING_WRAP_KEY_LEN);
    }
    if (wret == 0) {
        wret = wc_AesGcmEncrypt(&aes, ct, plain, SE_PAIRING_WRAP_PLAIN_LEN, nonce,
                                SE_PAIRING_WRAP_NONCE_LEN, tag, SE_PAIRING_WRAP_TAG_LEN, k_aad,
                                (word32)(sizeof(k_aad) - 1U));
    }
    wc_AesFree(&aes);
    wc_ForceZero(key, sizeof(key));
    wc_ForceZero(plain, sizeof(plain));
    if (wret != 0) {
        wc_ForceZero(blob, SE_PAIRING_WRAP_BLOB_LEN);
        return LT_CRYPTO_ERR;
    }
    *blob_len = (uint16_t)SE_PAIRING_WRAP_BLOB_LEN;
    return LT_OK;
}

lt_ret_t se_pairing_unwrap(const uint8_t *pw, uint8_t pw_len, const uint8_t *blob,
                           uint16_t blob_len, uint8_t *slot, uint8_t priv[32],
                           uint8_t pub[32])
{
    uint8_t key[SE_PAIRING_WRAP_KEY_LEN];
    uint8_t plain[SE_PAIRING_WRAP_PLAIN_LEN];
    const uint8_t *salt;
    const uint8_t *nonce;
    const uint8_t *ct;
    const uint8_t *tag;
    Aes aes;
    lt_ret_t ret;
    int wret;

    if ((pw == NULL) || (se_owner_pw_ok(pw, pw_len) == 0) || (blob == NULL) || (slot == NULL) ||
        (priv == NULL) || (pub == NULL) || (blob_len != (uint16_t)SE_PAIRING_WRAP_BLOB_LEN) ||
        (blob[0] != SE_PAIRING_WRAP_VER)) {
        return LT_PARAM_ERR;
    }

    salt = blob + 1U;
    nonce = salt + SE_PAIRING_WRAP_SALT_LEN;
    ct = nonce + SE_PAIRING_WRAP_NONCE_LEN;
    tag = ct + SE_PAIRING_WRAP_PLAIN_LEN;

    ret = pairing_kdf(pw, pw_len, salt, key);
    if (ret != LT_OK) {
        return ret;
    }

    wret = wc_AesInit(&aes, NULL, INVALID_DEVID);
    if (wret == 0) {
        wret = wc_AesGcmSetKey(&aes, key, SE_PAIRING_WRAP_KEY_LEN);
    }
    if (wret == 0) {
        wret = wc_AesGcmDecrypt(&aes, plain, ct, SE_PAIRING_WRAP_PLAIN_LEN, nonce,
                                SE_PAIRING_WRAP_NONCE_LEN, tag, SE_PAIRING_WRAP_TAG_LEN, k_aad,
                                (word32)(sizeof(k_aad) - 1U));
    }
    wc_AesFree(&aes);
    wc_ForceZero(key, sizeof(key));
    if (wret != 0) {
        wc_ForceZero(plain, sizeof(plain));
        return LT_CRYPTO_ERR;
    }
    if ((plain[0] < 1U) || (plain[0] > 3U)) {
        wc_ForceZero(plain, sizeof(plain));
        return LT_FAIL;
    }
    *slot = plain[0];
    (void)memcpy(priv, plain + 1U, 32U);
    (void)memcpy(pub, plain + 33U, 32U);
    wc_ForceZero(plain, sizeof(plain));
    return LT_OK;
}
