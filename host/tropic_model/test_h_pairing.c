/**
 * @file    test_h_pairing.c
 * @brief   Group H: pairing-key install, SH0 invalidate, session uses new key
 */
#include "test_harness.h"
#include "se_manage.h"
#include "se_pairing_wrap.h"
#include "se_tropic.h"
#include "se_tropic_mlkem.h"
#include "se_tropic_port.h"
#include "se_nv.h"
#include "libtropic_user_config.h"
#include "libtropic.h"
#include <string.h>

static int hex_nibble(char c)
{
    if ((c >= '0') && (c <= '9')) {
        return c - '0';
    }
    if ((c >= 'a') && (c <= 'f')) {
        return 10 + (c - 'a');
    }
    return -1;
}

static int hex_decode(const char *hex, uint8_t *out, size_t n)
{
    size_t i;

    if ((hex == NULL) || (out == NULL) || (strlen(hex) != (n * 2U))) {
        return -1;
    }
    for (i = 0U; i < n; i++) {
        int hi = hex_nibble(hex[i * 2U]);
        int lo = hex_nibble(hex[i * 2U + 1U]);
        if ((hi < 0) || (lo < 0)) {
            return -1;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

static int factory_session_fails(void)
{
    lt_handle_t h;
    lt_ret_t ret;

    (void)memset(&h, 0, sizeof(h));
    if (se_tropic_port_attach(&h) != SE_TROPIC_OK) {
        fprintf(stderr, "factory attach fail\n");
        return -1;
    }
    ret = lt_init(&h);
    if (ret != LT_OK) {
        fprintf(stderr, "factory init fail %s\n", lt_ret_verbose(ret));
        return -1;
    }
    ret = lt_reboot(&h, TR01_REBOOT);
    if (ret != LT_OK) {
        fprintf(stderr, "factory reboot fail %s\n", lt_ret_verbose(ret));
        (void)lt_deinit(&h);
        return -1;
    }
    ret = lt_verify_chip_and_start_secure_session(&h, SE_TROPIC_SH0_PRIV, SE_TROPIC_SH0_PUB,
                                                  TR01_PAIRING_KEY_SLOT_INDEX_0);
    (void)lt_deinit(&h);
    if (ret == LT_OK) {
        return 0;
    }
    return 1;
}

int main(void)
{
    lt_handle_t *h;
    uint32_t st;
    lt_ret_t ret;
    uint8_t pub[32];
    uint8_t tropic_pub[32];
    uint8_t priv[32];
    uint8_t bad_pub[32];
    uint8_t slot_out = 0U;
    const uint8_t slot = (uint8_t)TR01_PAIRING_KEY_SLOT_INDEX_1;
    char manage_msg[SE_MANAGE_MSG_MAX];
    uint8_t export_body[9];
    uint8_t short_export[8];
    uint8_t long_export[66];
    uint8_t extra_export[10];
    uint8_t blob[SE_PAIRING_WRAP_BLOB_LEN];
    uint8_t bad_blob[SE_PAIRING_WRAP_BLOB_LEN];
    uint8_t load_body[1U + 8U + SE_PAIRING_WRAP_BLOB_LEN];
    uint8_t bad_load[1U + 8U + SE_PAIRING_WRAP_BLOB_LEN];
    uint8_t plain_load[1U + 8U + 65U];
    uint8_t slot2 = 2U;
    uint8_t reset_body = 0U;
    static const uint8_t export_pw[] = "exportpw";
    static const uint8_t short_pw[] = "shortpw";
    static const uint8_t kem_pin[] = "pin-1234";

    setvbuf(stdout, NULL, _IONBF, 0);
    if (host_crypto_init() != 0) {
        return 1;
    }

    printf("=== H: pairing key ===\n");

    st = se_create_pairing_key_to_tropic(0U);
    TEST_ASSERT_EQ(st, SE_TROPIC_ERR, "create slot 0 refused");

    st = se_tropic_init_session();
    TEST_ASSERT_EQ(st, SE_TROPIC_OK, "init_session factory SH0");
    st = se_tropic_ping();
    TEST_ASSERT_EQ(st, SE_TROPIC_OK, "ping factory SH0");

    h = se_tropic_handle();
    TEST_ASSERT(h != NULL, "handle before pairing");
    ret = lt_pairing_key_read(h, tropic_pub, (lt_pkey_index_t)slot);
    TEST_ASSERT_EQ(ret, LT_L3_SLOT_EMPTY, "slot 1 empty before create");

    manage_msg[0] = '\0';
    st = se_manage_apply(SE_MANAGE_PAIRING, NULL, 0U, &slot, 1U, manage_msg,
                         (uint16_t)sizeof(manage_msg));
    TEST_ASSERT_EQ(st, SE_MANAGE_OK, "MANAGE PAIRING");
    TEST_ASSERT(strcmp(manage_msg, "PAIRING ok") == 0, "PAIRING reply has no key");

    st = se_tropic_pairing_pub_read(pub);
    TEST_ASSERT_EQ(st, SE_TROPIC_OK, "host pairing pub");

    st = se_tropic_ping();
    TEST_ASSERT_EQ(st, SE_TROPIC_OK, "ping with new pairing key");

    h = se_tropic_handle();
    TEST_ASSERT(h != NULL, "handle after confirm");
    ret = lt_pairing_key_read(h, tropic_pub, (lt_pkey_index_t)slot);
    TEST_ASSERT_EQ(ret, LT_OK, "read new pairing pub");
    TEST_ASSERT(memcmp(pub, tropic_pub, sizeof(pub)) == 0, "host pub matches Tropic slot 1");

    ret = lt_pairing_key_read(h, tropic_pub, TR01_PAIRING_KEY_SLOT_INDEX_0);
    TEST_ASSERT_EQ(ret, LT_L3_SLOT_INVALID, "factory SH0 slot invalid");

    st = se_create_pairing_key_to_tropic(slot);
    TEST_ASSERT_EQ(st, SE_TROPIC_PAIRING_PRESENT, "second create refuses existing NV pairing");
    manage_msg[0] = '\0';
    st = se_manage_apply(SE_MANAGE_PAIRING, NULL, 0U, &slot2, 1U, manage_msg,
                         (uint16_t)sizeof(manage_msg));
    TEST_ASSERT_EQ(st, SE_MANAGE_ERR, "MANAGE PAIRING refuses existing NV pairing");
    TEST_ASSERT(strcmp(manage_msg, "pairing present") == 0, "PAIRING pairing present reply");

    se_tropic_deinit_session();
    TEST_ASSERT(factory_session_fails() == 1, "factory SH0 handshake fails");

    st = se_tropic_init_session();
    TEST_ASSERT_EQ(st, SE_TROPIC_OK, "re-init uses new pairing key");
    st = se_tropic_ping();
    TEST_ASSERT_EQ(st, SE_TROPIC_OK, "ping after re-init with new key");

    st = se_tropic_pairing_export(&slot_out, priv, pub);
    TEST_ASSERT_EQ(st, SE_TROPIC_OK, "export host pairing key");
    TEST_ASSERT_EQ(slot_out, slot, "exported slot");

    short_export[0] = 7U;
    (void)memcpy(short_export + 1U, short_pw, 7U);
    manage_msg[0] = '\0';
    st = se_manage_apply(SE_MANAGE_PAIRING_EXPORT, NULL, 0U, short_export,
                         (uint16_t)sizeof(short_export), manage_msg, (uint16_t)sizeof(manage_msg));
    TEST_ASSERT_EQ(st, SE_MANAGE_PARSE, "EXPORT rejects a 7-character password");

    long_export[0] = 65U;
    (void)memset(long_export + 1U, 'a', 65U);
    manage_msg[0] = '\0';
    st = se_manage_apply(SE_MANAGE_PAIRING_EXPORT, NULL, 0U, long_export,
                         (uint16_t)sizeof(long_export), manage_msg, (uint16_t)sizeof(manage_msg));
    TEST_ASSERT_EQ(st, SE_MANAGE_PARSE, "EXPORT rejects a 65-character password");

    extra_export[0] = 8U;
    (void)memcpy(extra_export + 1U, export_pw, 8U);
    extra_export[9] = 0U;
    manage_msg[0] = '\0';
    st = se_manage_apply(SE_MANAGE_PAIRING_EXPORT, NULL, 0U, extra_export,
                         (uint16_t)sizeof(extra_export), manage_msg, (uint16_t)sizeof(manage_msg));
    TEST_ASSERT_EQ(st, SE_MANAGE_PARSE, "EXPORT rejects extra body bytes");

    export_body[0] = 8U;
    (void)memcpy(export_body + 1U, export_pw, 8U);
    manage_msg[0] = '\0';
    st = se_manage_apply(SE_MANAGE_PAIRING_EXPORT, NULL, 0U, export_body,
                         (uint16_t)sizeof(export_body), manage_msg, (uint16_t)sizeof(manage_msg));
    TEST_ASSERT_EQ(st, SE_MANAGE_OK, "MANAGE PAIRING EXPORT");
    TEST_ASSERT(strlen(manage_msg) == (SE_PAIRING_WRAP_BLOB_LEN * 2U), "export hex is 220 chars");
    TEST_ASSERT(hex_decode(manage_msg, blob, sizeof(blob)) == 0, "export blob hex");
    TEST_ASSERT(strstr(manage_msg, "PAIRING") == NULL, "export reply is blob hex only");
    TEST_ASSERT_EQ(blob[0], 2U, "export blob version 2");

    load_body[0] = 8U;
    (void)memcpy(load_body + 1U, export_pw, 8U);
    (void)memcpy(load_body + 9U, blob, sizeof(blob));
    manage_msg[0] = '\0';
    st = se_manage_apply(SE_MANAGE_PAIRING_LOAD, NULL, 0U, load_body, (uint16_t)sizeof(load_body),
                         manage_msg, (uint16_t)sizeof(manage_msg));
    TEST_ASSERT_EQ(st, SE_MANAGE_ERR, "LOAD refuses while NV pairing is present");
    TEST_ASSERT(strcmp(manage_msg, "pairing present") == 0, "LOAD pairing present reply");

    se_tropic_deinit_session();
    se_tropic_pairing_unload();
    TEST_ASSERT_EQ(se_nv_clear_pairing(), LT_OK, "simulate MCU rewrite (NV pairing gone)");

    st = se_tropic_init_session();
    TEST_ASSERT_EQ(st, SE_TROPIC_ERR, "rewrite without host backup cannot open L3");

    (void)memcpy(bad_pub, pub, sizeof(bad_pub));
    bad_pub[0] ^= 1U;
    st = se_tropic_pairing_load(slot, priv, bad_pub);
    TEST_ASSERT_EQ(st, SE_TROPIC_ERR, "load rejects pub that does not match priv");

    (void)memcpy(bad_blob, blob, sizeof(bad_blob));
    bad_blob[0] = 1U;
    (void)memcpy(bad_load, load_body, sizeof(bad_load));
    (void)memcpy(bad_load + 9U, bad_blob, sizeof(bad_blob));
    manage_msg[0] = '\0';
    st = se_manage_apply(SE_MANAGE_PAIRING_LOAD, NULL, 0U, bad_load, (uint16_t)sizeof(bad_load),
                         manage_msg, (uint16_t)sizeof(manage_msg));
    TEST_ASSERT_EQ(st, SE_MANAGE_ERR, "LOAD rejects blob version 1");

    (void)memcpy(bad_blob, blob, sizeof(bad_blob));
    bad_blob[SE_PAIRING_WRAP_BLOB_LEN - 1U] ^= 1U;
    (void)memcpy(bad_load + 9U, bad_blob, sizeof(bad_blob));
    manage_msg[0] = '\0';
    st = se_manage_apply(SE_MANAGE_PAIRING_LOAD, NULL, 0U, bad_load, (uint16_t)sizeof(bad_load),
                         manage_msg, (uint16_t)sizeof(manage_msg));
    TEST_ASSERT_EQ(st, SE_MANAGE_ERR, "LOAD rejects a damaged tag");

    plain_load[0] = 8U;
    (void)memcpy(plain_load + 1U, export_pw, 8U);
    (void)memset(plain_load + 9U, 0x11, 65U);
    manage_msg[0] = '\0';
    st = se_manage_apply(SE_MANAGE_PAIRING_LOAD, NULL, 0U, plain_load, (uint16_t)sizeof(plain_load),
                         manage_msg, (uint16_t)sizeof(manage_msg));
    TEST_ASSERT_EQ(st, SE_MANAGE_PARSE, "LOAD rejects a 65-byte body");

    (void)memcpy(bad_load, load_body, sizeof(bad_load));
    bad_load[1] ^= 1U;
    manage_msg[0] = '\0';
    st = se_manage_apply(SE_MANAGE_PAIRING_LOAD, NULL, 0U, bad_load, (uint16_t)sizeof(bad_load),
                         manage_msg, (uint16_t)sizeof(manage_msg));
    TEST_ASSERT_EQ(st, SE_MANAGE_ERR, "LOAD rejects wrong password");

    manage_msg[0] = '\0';
    st = se_manage_apply(SE_MANAGE_PAIRING_LOAD, NULL, 0U, load_body, (uint16_t)sizeof(load_body),
                         manage_msg, (uint16_t)sizeof(manage_msg));
    TEST_ASSERT_EQ(st, SE_MANAGE_OK, "MANAGE PAIRING LOAD");
    TEST_ASSERT(strcmp(manage_msg, "PAIRING LOAD ok") == 0, "LOAD ok reply");
    st = se_tropic_ping();
    TEST_ASSERT_EQ(st, SE_TROPIC_OK, "ping after pairing LOAD");

    TEST_ASSERT_EQ(se_tropic_kem_init_probe(), SE_TROPIC_OK, "slot 510 empty before KEM INIT");
    TEST_ASSERT_EQ(se_tropic_kem_init_confirm(kem_pin, 8U), SE_TROPIC_OK, "KEM INIT");
    TEST_ASSERT_EQ(se_tropic_kem_init_probe(), SE_TROPIC_SLOT_OCC, "slot 510 occupied");

    se_tropic_deinit_session();
    se_tropic_pairing_unload();
    TEST_ASSERT_EQ(se_nv_clear_pairing(), LT_OK, "simulate MCU rewrite before reset checks");
    TEST_ASSERT_EQ(se_tropic_init_session(), SE_TROPIC_ERR, "L3 down after pairing NV wipe");

    manage_msg[0] = '\0';
    st = se_manage_apply(SE_MANAGE_TROPIC_RESET, NULL, 0U, NULL, 0U, manage_msg,
                         (uint16_t)sizeof(manage_msg));
    TEST_ASSERT_EQ(st, SE_MANAGE_ERR, "TROPIC RESET fails without L3");

    manage_msg[0] = '\0';
    st = se_manage_apply(SE_MANAGE_PAIRING_LOAD, NULL, 0U, load_body, (uint16_t)sizeof(load_body),
                         manage_msg, (uint16_t)sizeof(manage_msg));
    TEST_ASSERT_EQ(st, SE_MANAGE_OK, "LOAD after rewrite");
    TEST_ASSERT_EQ(se_tropic_kem_init_probe(), SE_TROPIC_SLOT_OCC,
                   "PAIRING LOAD does not wipe occupied slot 510");

    manage_msg[0] = '\0';
    st = se_manage_apply(SE_MANAGE_TROPIC_RESET, kem_pin, 8U, NULL, 0U, manage_msg,
                         (uint16_t)sizeof(manage_msg));
    TEST_ASSERT_EQ(st, SE_MANAGE_PARSE, "TROPIC RESET rejects a PIN");

    manage_msg[0] = '\0';
    st = se_manage_apply(SE_MANAGE_TROPIC_RESET, NULL, 0U, &reset_body, 1U, manage_msg,
                         (uint16_t)sizeof(manage_msg));
    TEST_ASSERT_EQ(st, SE_MANAGE_PARSE, "TROPIC RESET rejects a non-empty body");

    manage_msg[0] = '\0';
    st = se_manage_apply(SE_MANAGE_TROPIC_RESET, NULL, 0U, NULL, 0U, manage_msg,
                         (uint16_t)sizeof(manage_msg));
    TEST_ASSERT_EQ(st, SE_MANAGE_OK, "MANAGE TROPIC RESET");
    TEST_ASSERT(strcmp(manage_msg, "TROPIC RESET ok") == 0, "TROPIC RESET ok reply");
    TEST_ASSERT_EQ(se_tropic_kem_init_probe(), SE_TROPIC_OK, "slot 510 empty after TROPIC RESET");
    TEST_ASSERT_EQ(se_tropic_kem_init_confirm(kem_pin, 8U), SE_TROPIC_OK, "KEM INIT after reset");
    st = se_tropic_ping();
    TEST_ASSERT_EQ(st, SE_TROPIC_OK, "ping after TROPIC RESET");

    se_tropic_deinit_session();
    wc_ForceZero(priv, sizeof(priv));
    wc_ForceZero(blob, sizeof(blob));

    host_crypto_deinit();
    printf("PASS H\n");
    return 0;
}
