/**
 * @file    test_m_nv_journal.c
 * @brief   One NV tail: fill, arm, cursors, and the TIME floor
 *
 * Append does not erase. A torn record leaves the previous value. Encrypt and
 * decrypt fold while 1024 bytes are still free. A provision record that does
 * not fit is refused and the page stays.
 */
#include "test_harness.h"
#include "host_tropic.h"
#include "se_le.h"
#include "se_nv.h"
#include "se_tropic.h"
#include "se_tropic_port.h"
#include "se_tropic_rmem.h"
#include "libtropic.h"
#include <stdio.h>
#include <string.h>

#define TAIL_OFF 3920u
#define TAIL_LEN (SE_NV_PAGE_SIZE - TAIL_OFF)
#define RESERVE 1024u
#define STEP 16u
#define FILL_LEN 48u
#define OFF_VER 36u
#define OFF_TIME 42u
#define OFF_CUR_E 78u

static uint8_t s_page[SE_NV_PAGE_SIZE];
static uint8_t s_snap[SE_NV_PAGE_SIZE];
static uint8_t s_dwk[SE_NV_DWK_LEN];

static int reset_page(void)
{
    (void)memset(s_page, 0xff, sizeof(s_page));
    (void)memset(s_page, 0xA5, SE_NV_DWK_LEN);
    s_page[0] = 0xD1;
    TEST_ASSERT_EQ(se_tropic_port_nv_raw_write(s_page, SE_NV_PAGE_SIZE), LT_OK, "reset nv");
    (void)memcpy(s_dwk, s_page, SE_NV_DWK_LEN);
    host_nv_page_write_reset();
    return 0;
}

static int load_page(void)
{
    TEST_ASSERT_EQ(se_tropic_port_nv_page_read(s_page), LT_OK, "read nv");
    return 0;
}

static int dwk_same(void)
{
    if (load_page() != 0) {
        return 1;
    }
    TEST_ASSERT(memcmp(s_page, s_dwk, SE_NV_DWK_LEN) == 0, "dwk regenerated");
    return 0;
}

static int snapshot(void)
{
    if (load_page() != 0) {
        return 1;
    }
    (void)memcpy(s_snap, s_page, sizeof(s_snap));
    return 0;
}

static int prefix_same(void)
{
    if (load_page() != 0) {
        return 1;
    }
    TEST_ASSERT(memcmp(s_page, s_snap, TAIL_OFF) == 0, "cold record changed");
    return 0;
}

static int region_ff(uint16_t off, uint16_t len)
{
    uint16_t i;

    if (load_page() != 0) {
        return 1;
    }
    for (i = 0U; i < len; i++) {
        if (s_page[off + i] != 0xffu) {
            fprintf(stderr, "FAIL byte %u is 0x%02x, expected 0xff\n", (unsigned)(off + i),
                    s_page[off + i]);
            return 1;
        }
    }
    return 0;
}

static void fill_id(uint8_t tag, uint8_t id[SE_NV_FILL_ID_LEN])
{
    (void)memset(id, tag, SE_NV_FILL_ID_LEN);
}

static int test_torn(void)
{
    uint8_t id[SE_NV_FILL_ID_LEN];
    uint8_t torn[STEP];
    uint16_t cursor = 0U;
    uint32_t writes;
    uint16_t at = (uint16_t)(TAIL_OFF + FILL_LEN + STEP + STEP);

    printf("torn record\n");
    if (reset_page() != 0) {
        return 1;
    }
    fill_id(0x11, id);
    TEST_ASSERT_EQ(se_nv_commit_fill(id), LT_OK, "fill");
    TEST_ASSERT_EQ(se_nv_arm_otp_cursors(10U, 400U), LT_OK, "arm");
    writes = host_nv_page_write_count();
    TEST_ASSERT_EQ(se_nv_set_cursor(SE_NV_OTP_ENCRYPT, 25U), LT_OK, "append cursor");
    TEST_ASSERT_EQ(host_nv_page_write_count(), writes, "append erased the page");

    (void)memset(torn, 0, sizeof(torn));
    torn[0] = 0x11u;
    se_put_u16le(torn + 4, 99U);
    TEST_ASSERT_EQ(se_tropic_port_nv_program(at, torn, STEP), LT_OK, "plant torn record");
    TEST_ASSERT_EQ(se_nv_get_cursor(SE_NV_OTP_ENCRYPT, &cursor), LT_OK, "cursor after tear");
    TEST_ASSERT_EQ(cursor, 25u, "previous cursor stands");
    TEST_ASSERT_EQ(se_nv_set_cursor(SE_NV_OTP_ENCRYPT, 26U), LT_FAIL, "no rewrite after tear");
    TEST_ASSERT_EQ(host_nv_page_write_count(), writes, "tear recovery erased");
    if (dwk_same() != 0) {
        return 1;
    }
    return 0;
}

static int test_provision_keeps_page(void)
{
    uint8_t id[SE_NV_FILL_ID_LEN];
    uint16_t cursor = 0U;
    uint32_t floor = 0U;
    int present = 0;
    uint32_t writes;

    printf("provision keeps page\n");
    if (reset_page() != 0) {
        return 1;
    }
    fill_id(0x21, id);
    TEST_ASSERT_EQ(se_nv_commit_fill(id), LT_OK, "fill A");
    TEST_ASSERT_EQ(se_nv_arm_otp_cursors(10U, 400U), LT_OK, "arm A");
    TEST_ASSERT_EQ(se_nv_set_cursor(SE_NV_OTP_ENCRYPT, 25U), LT_OK, "stale cursor");
    TEST_ASSERT_EQ(se_nv_set_cursor(SE_NV_OTP_DECRYPT, 410U), LT_OK, "stale decrypt");
    TEST_ASSERT_EQ(se_nv_set_time_floor(5000U, 1), LT_OK, "floor before next fill");
    writes = host_nv_page_write_count();
    if (snapshot() != 0) {
        return 1;
    }
    fill_id(0x22, id);
    TEST_ASSERT_EQ(se_nv_commit_fill(id), LT_OK, "fill B");
    TEST_ASSERT_EQ(se_nv_arm_otp_cursors(20U, 500U), LT_OK, "arm B");
    TEST_ASSERT_EQ(host_nv_page_write_count(), writes, "provision erased");
    if (prefix_same() != 0) {
        return 1;
    }
    TEST_ASSERT_EQ(se_nv_get_cursor(SE_NV_OTP_ENCRYPT, &cursor), LT_OK, "get enc");
    TEST_ASSERT_EQ(cursor, 20u, "new arm base wins");
    TEST_ASSERT_EQ(se_nv_get_cursor(SE_NV_OTP_DECRYPT, &cursor), LT_OK, "get dec");
    TEST_ASSERT_EQ(cursor, 500u, "new decrypt base wins");
    TEST_ASSERT_EQ(se_nv_get_time_floor(&floor, &present), LT_OK, "floor after fill");
    TEST_ASSERT_EQ(present, 1, "floor present");
    TEST_ASSERT_EQ(floor, 5000u, "floor not lowered by a new fill");
    if (dwk_same() != 0) {
        return 1;
    }
    return 0;
}

static int test_provision_refused(void)
{
    uint8_t id[SE_NV_FILL_ID_LEN];
    uint8_t got[SE_NV_FILL_ID_LEN];
    uint32_t writes;
    unsigned int i;
    lt_ret_t ret = LT_OK;

    printf("provision refused when the tail is full\n");
    if (reset_page() != 0) {
        return 1;
    }
    for (i = 0U; i < 64U; i++) {
        fill_id((uint8_t)i, id);
        ret = se_nv_commit_fill(id);
        if (ret != LT_OK) {
            break;
        }
        ret = se_nv_arm_otp_cursors((uint16_t)(10U + i), (uint16_t)(100U + i));
        if (ret != LT_OK) {
            break;
        }
        ret = se_nv_set_pad_plain(32U);
        if (ret != LT_OK) {
            break;
        }
        ret = se_nv_set_otp_ends((uint16_t)(11U + i), (uint16_t)(101U + i));
        if (ret != LT_OK) {
            break;
        }
    }
    writes = host_nv_page_write_count();
    TEST_ASSERT(ret != LT_OK, "tail eventually refuses a provision record");
    TEST_ASSERT_EQ(writes, 0u, "refusal erased the page");
    TEST_ASSERT_EQ(se_nv_get_fill_id(got), LT_OK, "last successful fill kept");
    if (dwk_same() != 0) {
        return 1;
    }
    return 0;
}

static int test_time_fold(void)
{
    uint32_t floor = 0U;
    int present = 0;
    uint32_t used = 0U;
    uint32_t n = 1U;
    uint32_t writes;

    printf("time-floor fold\n");
    if (reset_page() != 0) {
        return 1;
    }
    TEST_ASSERT_EQ(se_nv_set_time_floor(1000U, 1), LT_OK, "set 1000");
    TEST_ASSERT_EQ(se_nv_set_time_floor(1000U, 1), LT_OK, "equal floor");
    TEST_ASSERT_EQ(se_nv_set_time_floor(999U, 1), LT_OK, "lower floor");
    TEST_ASSERT_EQ(se_nv_get_time_floor(&floor, &present), LT_OK, "get");
    TEST_ASSERT_EQ(present, 1, "present");
    TEST_ASSERT_EQ(floor, 1000u, "not lowered");
    if (reset_page() != 0) {
        return 1;
    }
    while ((TAIL_LEN - used) >= (RESERVE + STEP)) {
        TEST_ASSERT_EQ(se_nv_set_time_floor(n, 1), LT_OK, "time append");
        used += STEP;
        n++;
    }
    TEST_ASSERT_EQ(host_nv_page_write_count(), 0u, "time above the line erased");
    TEST_ASSERT_EQ(se_nv_get_time_floor(&floor, &present), LT_OK, "floor before fold");
    TEST_ASSERT_EQ(floor, n - 1U, "last appended floor");
    writes = host_nv_page_write_count();
    TEST_ASSERT_EQ(se_nv_set_time_floor(n, 1), LT_OK, "time fold");
    TEST_ASSERT_EQ(host_nv_page_write_count(), writes + 1u, "time fold erases once");
    TEST_ASSERT_EQ(se_nv_get_time_floor(&floor, &present), LT_OK, "folded get");
    TEST_ASSERT_EQ(floor, n, "folded value");
    if (load_page() != 0) {
        return 1;
    }
    TEST_ASSERT_EQ(se_u32le(s_page + OFF_TIME), n, "cold time");
    TEST_ASSERT_EQ(se_u16le(s_page + OFF_VER), 11u, "version 11");
    if (region_ff((uint16_t)(TAIL_OFF + STEP), (uint16_t)(SE_NV_PAGE_SIZE - TAIL_OFF - STEP)) != 0) {
        return 1;
    }
    writes = host_nv_page_write_count();
    TEST_ASSERT_EQ(se_nv_set_time_floor(n - 1U, 1), LT_OK, "do not lower after fold");
    TEST_ASSERT_EQ(se_nv_get_time_floor(&floor, &present), LT_OK, "still folded");
    TEST_ASSERT_EQ(floor, n, "floor held");
    TEST_ASSERT_EQ(se_nv_set_time_floor(n + 1U, 1), LT_OK, "append after fold");
    TEST_ASSERT_EQ(host_nv_page_write_count(), writes, "post-fold append erased");
    TEST_ASSERT_EQ(se_nv_get_time_floor(&floor, &present), LT_OK, "post-fold get");
    TEST_ASSERT_EQ(floor, n + 1U, "post-fold value");
    if (dwk_same() != 0) {
        return 1;
    }
    return 0;
}

static int test_cold_update_folds(void)
{
    uint8_t hash[SE_NV_PEER_HASH_LEN];
    uint32_t floor = 0U;
    int present = 0;
    uint32_t writes;

    printf("cold update folds the tail\n");
    if (reset_page() != 0) {
        return 1;
    }
    TEST_ASSERT_EQ(se_nv_set_time_floor(4242U, 0), LT_OK, "time");
    writes = host_nv_page_write_count();
    (void)memset(hash, 0x22, sizeof(hash));
    TEST_ASSERT_EQ(se_nv_peer_add((const uint8_t *)"Ann", 3U, hash, 32U), LT_OK, "peer");
    TEST_ASSERT_EQ(host_nv_page_write_count(), writes + 1u, "peer erase once");
    if (region_ff(TAIL_OFF, (uint16_t)(SE_NV_PAGE_SIZE - TAIL_OFF)) != 0) {
        return 1;
    }
    TEST_ASSERT_EQ(se_u32le(s_page + OFF_TIME), 4242u, "time folded into cold");
    TEST_ASSERT_EQ(se_nv_get_time_floor(&floor, &present), LT_OK, "time after peer");
    TEST_ASSERT_EQ(present, 1, "time present");
    TEST_ASSERT_EQ(floor, 4242u, "time kept");
    if (dwk_same() != 0) {
        return 1;
    }
    return 0;
}

static int test_cursor_fold(void)
{
    lt_handle_t *h;
    uint8_t id[SE_NV_FILL_ID_LEN];
    uint16_t base = 0U;
    uint16_t cursor = 0U;
    uint32_t used = FILL_LEN + STEP;
    uint32_t n = 0U;
    uint32_t writes;

    printf("cursor fold\n");
    if (reset_page() != 0) {
        return 1;
    }
    TEST_ASSERT_EQ(se_tropic_init_session(), SE_TROPIC_OK, "session");
    h = se_tropic_handle();
    TEST_ASSERT(h != NULL, "handle");
    fill_id(0x45, id);
    TEST_ASSERT_EQ(se_nv_commit_fill(id), LT_OK, "fill");
    TEST_ASSERT_EQ(se_tropic_qkd_arm_halves(h, 1U), LT_OK, "arm");
    TEST_ASSERT_EQ(se_nv_get_cursor(SE_NV_OTP_ENCRYPT, &base), LT_OK, "base");
    while ((TAIL_LEN - used) >= (RESERVE + STEP)) {
        n++;
        TEST_ASSERT_EQ(se_nv_set_cursor(SE_NV_OTP_ENCRYPT, (uint16_t)(base + n)), LT_OK,
                       "cursor append");
        used += STEP;
    }
    writes = host_nv_page_write_count();
    TEST_ASSERT_EQ(writes, 0u, "cursors above the line erased");
    TEST_ASSERT_EQ(se_nv_set_pad_plain(32U), LT_OK, "pad inside the reserve");
    TEST_ASSERT_EQ(host_nv_page_write_count(), writes, "reserve record erased");
    TEST_ASSERT_EQ(se_nv_set_cursor(SE_NV_OTP_ENCRYPT, (uint16_t)(base + n + 1U)),
                   SE_TROPIC_LT_TAMPERED, "counters checked before erase");
    TEST_ASSERT_EQ(host_nv_page_write_count(), writes, "rejected fold erased");
    TEST_ASSERT_EQ(se_nv_get_cursor(SE_NV_OTP_ENCRYPT, &cursor), LT_OK, "cursor after reject");
    TEST_ASSERT_EQ(cursor, (uint16_t)(base + n), "previous cursor stands");
    TEST_ASSERT_EQ(lt_mcounter_init(h, SE_TROPIC_QKD_MCOUNTER_ENCRYPT,
                                    (uint32_t)(base + n + 1U)),
                   LT_OK, "sync fold cursor");
    TEST_ASSERT_EQ(se_nv_set_cursor(SE_NV_OTP_ENCRYPT, (uint16_t)(base + n + 1U)), LT_OK,
                   "cursor fold");
    TEST_ASSERT_EQ(host_nv_page_write_count(), writes + 1u, "cursor fold erases once");
    TEST_ASSERT_EQ(se_nv_get_cursor(SE_NV_OTP_ENCRYPT, &cursor), LT_OK, "folded cursor");
    TEST_ASSERT_EQ(cursor, (uint16_t)(base + n + 1U), "folded value");
    if (load_page() != 0) {
        return 1;
    }
    TEST_ASSERT_EQ(se_u16le(s_page + OFF_CUR_E), (uint16_t)(base + n + 1U), "cold cursor");
    se_tropic_deinit_session();
    if (dwk_same() != 0) {
        return 1;
    }
    return 0;
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (host_crypto_init() != 0) {
        return 1;
    }
    printf("=== M: NV tail ===\n");
    if (test_torn() != 0) {
        return 1;
    }
    if (test_provision_keeps_page() != 0) {
        return 1;
    }
    if (test_provision_refused() != 0) {
        return 1;
    }
    if (test_time_fold() != 0) {
        return 1;
    }
    if (test_cold_update_folds() != 0) {
        return 1;
    }
    if (test_cursor_fold() != 0) {
        return 1;
    }
    host_crypto_deinit();
    printf("PASS M\n");
    return 0;
}
