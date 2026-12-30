/**
 * @file    se_pairing_wrap.h
 * @brief   Password wrap of the host pairing key for PAIRING EXPORT / LOAD
 */
#ifndef SE_PAIRING_WRAP_H
#define SE_PAIRING_WRAP_H

#include <stdint.h>
#include "libtropic.h"

#ifdef __cplusplus
extern "C" {
#endif

#define SE_PAIRING_WRAP_SALT_LEN  16u
#define SE_PAIRING_WRAP_NONCE_LEN 12u
#define SE_PAIRING_WRAP_TAG_LEN   16u
#define SE_PAIRING_WRAP_PLAIN_LEN 65u
#define SE_PAIRING_WRAP_BLOB_LEN  (1u + SE_PAIRING_WRAP_SALT_LEN + SE_PAIRING_WRAP_NONCE_LEN + \
                                   SE_PAIRING_WRAP_PLAIN_LEN + SE_PAIRING_WRAP_TAG_LEN)
#define SE_PAIRING_WRAP_ITERS     100000u

/**
 * Wrap slot||priv||pub under a key derived from @p pw and a fresh salt.
 * @p blob_len must be at least SE_PAIRING_WRAP_BLOB_LEN.
 */
lt_ret_t se_pairing_wrap(const uint8_t *pw, uint8_t pw_len, uint8_t slot,
                         const uint8_t priv[32], const uint8_t pub[32],
                         uint8_t *blob, uint16_t blob_cap, uint16_t *blob_len);

/**
 * Unwrap a PAIRING EXPORT blob. Fails on a wrong password or a damaged blob.
 */
lt_ret_t se_pairing_unwrap(const uint8_t *pw, uint8_t pw_len, const uint8_t *blob,
                           uint16_t blob_len, uint8_t *slot, uint8_t priv[32],
                           uint8_t pub[32]);

#ifdef __cplusplus
}
#endif

#endif /* SE_PAIRING_WRAP_H */
