/**
 * @file    test_m_nv_journal.c
 * @brief   Group M: cursor / TIME journal on the secret page
 *
 * Append does not erase. A torn record leaves the previous cursor. A new
 * provision leaves the page intact and its arm bases win. The 215th journal
 * record folds once. A v10 image with an empty journal still loads.
 */
#include "test_harness.h"
#include "host_tropic.h"
#include "se_le.h"
#include "se_nv.h"
#include "se_tropic.h"
#include "se_tropic_port.h"
#include "se_tropic_rmem.h"
#include "libtropic.h"
#include <string.h>

#define JRN_OFF 3920u
#define LOG_OFF 7344u
#define JRN_REC 16u
#define JRN_SLOTS 214u
#define OFF_MAGIC 32u
#define OFF_VER 36u
#define OFF_TIME 42u
#define OFF_FILL 46u
#define OFF_CUR_E 78u
#define OFF_CUR_D 80u
#define OFF_BASE_E 82u
#define OFF_BASE_D 84u
#define OFF_PAD 86u
#define OFF_END_E 88u
#define OFF_END_D 90u

static uint8_t s_page[SE_NV_PAGE_SIZE];
static uint8_t s_snap[SE_NV_PAGE_SIZE];
static uint8_t s_dwk[SE_NV_DWK_LEN];

static uint16_t log_crc(const uint8_t *slot, uint16_t len)
{
    uint16_t s = 0xA55Au;
    uint16_t i;

    for (i = 0U; i < len; i++) {
        if ((i == 2U) || (i == 3U)) {
            continue;
        }
        s = (uint16_t)(((s << 1) | (s >> 15)) + slot[i]);
    }
    return (s == 0U) ? 1U : s;
}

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
    TEST_ASSERT(memcmp(s_page, s_snap, LOG_OFF) == 0, "bytes below the provision tail changed");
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

static int fill_id(uint8_t tag, uint8_t id[SE_NV_FILL_ID_LEN])
{
    (void)memset(id, tag, SE_NV_FILL_ID_LEN);
    return 0;
}

static int test_torn(void)
{
    uint8_t id[SE_NV_FILL_ID_LEN];
    uint8_t torn[JRN_REC];
    uint16_t cursor = 0U;
    uint32_t writes;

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
    if (load_page() != 0) {
        return 1;
    }
    TEST_ASSERT_EQ(s_page[JRN_OFF], 0x11u, "encrypt-cursor type");
    TEST_ASSERT_EQ(s_page[JRN_OFF + 1u], 1u, "fill ordinal");
    TEST_ASSERT_EQ(se_u16le(s_page + JRN_OFF + 4u), 25u, "cursor payload");
    TEST_ASSERT_EQ(se_u16le(s_page + OFF_CUR_E), 0xffffu, "cold cursor stayed erased");

    (void)memset(torn, 0, sizeof(torn));
    torn[0] = 0x11u;
    torn[1] = 1u;
    se_put_u16le(torn + 4, 99U);
    TEST_ASSERT_EQ(se_tropic_port_nv_program((uint16_t)(JRN_OFF + JRN_REC), torn, JRN_REC), LT_OK,
                   "plant torn record");
    TEST_ASSERT_EQ(se_nv_get_cursor(SE_NV_OTP_ENCRYPT, &cursor), LT_OK, "cursor after tear");
    TEST_ASSERT_EQ(cursor, 25u, "previous cursor stands");
    if (snapshot() != 0) {
        return 1;
    }
    TEST_ASSERT_EQ(se_nv_set_cursor(SE_NV_OTP_ENCRYPT, 26U), LT_FAIL, "no rewrite after tear");
    TEST_ASSERT_EQ(host_nv_page_write_count(), writes, "tear recovery erased");
    if (load_page() != 0) {
        return 1;
    }
    TEST_ASSERT(memcmp(s_page, s_snap, SE_NV_PAGE_SIZE) == 0, "page rewritten after tear");
    TEST_ASSERT_EQ(se_nv_get_cursor(SE_NV_OTP_ENCRYPT, &cursor), LT_OK, "cursor still previous");
    TEST_ASSERT_EQ(cursor, 25u, "cursor unchanged");
    if (dwk_same() != 0) {
        return 1;
    }
    return 0;
}

static int test_provision_keeps_page(void)
{
    uint8_t id[SE_NV_FILL_ID_LEN];
    uint16_t cursor = 0U;
    uint16_t base_e = 0U;
    uint16_t base_d = 0U;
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
    TEST_ASSERT_EQ(s_page[JRN_OFF], 0x11u, "stale encrypt record kept");
    TEST_ASSERT_EQ(s_page[JRN_OFF + JRN_REC], 0x12u, "stale decrypt record kept");
    TEST_ASSERT_EQ(se_nv_get_cursor(SE_NV_OTP_ENCRYPT, &cursor), LT_OK, "get enc");
    TEST_ASSERT_EQ(cursor, 20u, "new arm base wins");
    TEST_ASSERT_EQ(se_nv_get_cursor(SE_NV_OTP_DECRYPT, &cursor), LT_OK, "get dec");
    TEST_ASSERT_EQ(cursor, 500u, "new decrypt base wins");
    TEST_ASSERT_EQ(se_nv_get_otp_bases(&base_e, &base_d), LT_OK, "bases");
    TEST_ASSERT_EQ(base_e, 20u, "base enc");
    TEST_ASSERT_EQ(base_d, 500u, "base dec");
    if (dwk_same() != 0) {
        return 1;
    }
    return 0;
}

static int test_ninth_provision_refused(void)
{
    uint8_t id[SE_NV_FILL_ID_LEN];
    uint8_t got[SE_NV_FILL_ID_LEN];
    uint16_t pad = 0U;
    uint32_t writes;
    unsigned int i;

    printf("ninth provision\n");
    if (reset_page() != 0) {
        return 1;
    }
    for (i = 0U; i < 8U; i++) {
        fill_id((uint8_t)(0x30u + i), id);
        TEST_ASSERT_EQ(se_nv_commit_fill(id), LT_OK, "fill");
        TEST_ASSERT_EQ(se_nv_arm_otp_cursors((uint16_t)(10U + i), (uint16_t)(100U + i)), LT_OK,
                       "arm");
        TEST_ASSERT_EQ(se_nv_set_pad_plain(32U), LT_OK, "pad");
        TEST_ASSERT_EQ(se_nv_set_otp_ends((uint16_t)(11U + i), (uint16_t)(101U + i)), LT_OK,
                       "ends");
    }
    writes = host_nv_page_write_count();
    TEST_ASSERT_EQ(writes, 0u, "eight fills erased");
    fill_id(0x39, id);
    TEST_ASSERT_EQ(se_nv_commit_fill(id), LT_OK, "ninth fill still fits");
    TEST_ASSERT_EQ(se_nv_arm_otp_cursors(80U, 180U), LT_OK, "ninth arm still fits");
    TEST_ASSERT_EQ(se_nv_set_pad_plain(32U), LT_OK, "ninth pad still fits");
    TEST_ASSERT_EQ(se_nv_set_otp_ends(81U, 181U), LT_FAIL, "ninth ends refused");
    TEST_ASSERT_EQ(host_nv_page_write_count(), writes, "refusal erased the page");
    TEST_ASSERT_EQ(se_nv_get_fill_id(got), LT_OK, "ninth fill kept");
    TEST_ASSERT(memcmp(got, id, sizeof(id)) == 0, "fill id");
    TEST_ASSERT_EQ(se_nv_get_pad_plain(&pad), LT_OK, "pad kept");
    TEST_ASSERT_EQ(pad, 32u, "pad value");
    if (load_page() != 0) {
        return 1;
    }
    TEST_ASSERT_EQ(s_page[OFF_MAGIC], 0xffu, "provision wrote a cold record");
    if (dwk_same() != 0) {
        return 1;
    }
    return 0;
}

static int test_time_fold(void)
{
    uint32_t floor = 0U;
    int present = 0;
    uint32_t i;
    uint32_t writes;

    printf("time-floor fold\n");
    if (reset_page() != 0) {
        return 1;
    }
    TEST_ASSERT_EQ(se_nv_set_time_floor(1000U), LT_OK, "set 1000");
    TEST_ASSERT_EQ(se_nv_set_time_floor(1000U), LT_OK, "equal floor");
    TEST_ASSERT_EQ(se_nv_set_time_floor(999U), LT_OK, "lower floor");
    TEST_ASSERT_EQ(se_nv_get_time_floor(&floor, &present), LT_OK, "get");
    TEST_ASSERT_EQ(present, 1, "present");
    TEST_ASSERT_EQ(floor, 1000u, "not lowered");
    if (load_page() != 0) {
        return 1;
    }
    TEST_ASSERT_EQ(s_page[JRN_OFF + JRN_REC], 0xffu, "equal floor appended");
    TEST_ASSERT_EQ(s_page[JRN_OFF], 0x13u, "time type");
    TEST_ASSERT_EQ(s_page[JRN_OFF + 1u], 0u, "ordinal before any fill");
    TEST_ASSERT_EQ(se_u32le(s_page + JRN_OFF + 4u), 1000u, "time payload");

    if (reset_page() != 0) {
        return 1;
    }
    for (i = 1U; i <= JRN_SLOTS; i++) {
        TEST_ASSERT_EQ(se_nv_set_time_floor(i), LT_OK, "fill journal");
    }
    TEST_ASSERT_EQ(host_nv_page_write_count(), 0u, "full journal erased early");
    if (load_page() != 0) {
        return 1;
    }
    TEST_ASSERT_EQ(s_page[OFF_MAGIC], 0xffu, "cold record appeared early");
    TEST_ASSERT_EQ(s_page[JRN_OFF], 0x13u, "first time record");
    TEST_ASSERT_EQ(se_u32le(s_page + JRN_OFF + 4u), 1u, "first time value");
    TEST_ASSERT(s_page[JRN_OFF + (JRN_SLOTS - 1u) * JRN_REC] != 0xffu, "last slot empty");
    writes = host_nv_page_write_count();
    TEST_ASSERT_EQ(se_nv_set_time_floor(JRN_SLOTS + 1u), LT_OK, "fold");
    TEST_ASSERT_EQ(host_nv_page_write_count(), writes + 1u, "fold erases once");
    TEST_ASSERT_EQ(se_nv_get_time_floor(&floor, &present), LT_OK, "folded get");
    TEST_ASSERT_EQ(present, 1, "folded present");
    TEST_ASSERT_EQ(floor, JRN_SLOTS + 1u, "folded value");
    if (region_ff(JRN_OFF, (uint16_t)(SE_NV_PAGE_SIZE - JRN_OFF)) != 0) {
        return 1;
    }
    TEST_ASSERT_EQ(se_u32le(s_page + OFF_MAGIC), 0x53454E56u, "magic");
    TEST_ASSERT_EQ(se_u16le(s_page + OFF_VER), 11u, "version 11");
    TEST_ASSERT_EQ(se_u32le(s_page + OFF_TIME), JRN_SLOTS + 1u, "cold time");
    if (dwk_same() != 0) {
        return 1;
    }
    writes = host_nv_page_write_count();
    TEST_ASSERT_EQ(se_nv_set_time_floor(JRN_SLOTS), LT_OK, "do not lower after fold");
    TEST_ASSERT_EQ(se_nv_get_time_floor(&floor, &present), LT_OK, "still folded");
    TEST_ASSERT_EQ(floor, JRN_SLOTS + 1u, "floor held");
    TEST_ASSERT_EQ(se_nv_set_time_floor(JRN_SLOTS + 2u), LT_OK, "append after fold");
    TEST_ASSERT_EQ(host_nv_page_write_count(), writes, "post-fold append erased");
    TEST_ASSERT_EQ(se_nv_get_time_floor(&floor, &present), LT_OK, "post-fold get");
    TEST_ASSERT_EQ(floor, JRN_SLOTS + 2u, "post-fold value");
    return 0;
}

static int test_cold_update_folds(void)
{
    uint8_t hash[SE_NV_PEER_HASH_LEN];
    uint32_t floor = 0U;
    int present = 0;
    uint32_t writes;

    printf("cold update folds journal\n");
    if (reset_page() != 0) {
        return 1;
    }
    TEST_ASSERT_EQ(se_nv_set_time_floor(4242U), LT_OK, "time");
    writes = host_nv_page_write_count();
    (void)memset(hash, 0x22, sizeof(hash));
    TEST_ASSERT_EQ(se_nv_peer_add((const uint8_t *)"Ann", 3U, hash, 32U), LT_OK, "peer");
    TEST_ASSERT_EQ(host_nv_page_write_count(), writes + 1u, "peer erase once");
    if (region_ff(JRN_OFF, (uint16_t)(SE_NV_PAGE_SIZE - JRN_OFF)) != 0) {
        return 1;
    }
    TEST_ASSERT_EQ(se_u32le(s_page + OFF_TIME), 4242u, "time folded into cold");
    TEST_ASSERT_EQ(se_u16le(s_page + OFF_VER), 11u, "upgraded version");
    TEST_ASSERT_EQ(se_nv_get_time_floor(&floor, &present), LT_OK, "time after peer");
    TEST_ASSERT_EQ(present, 1, "time present");
    TEST_ASSERT_EQ(floor, 4242u, "time kept");
    if (dwk_same() != 0) {
        return 1;
    }
    return 0;
}

static int test_v10(void)
{
    uint8_t id[SE_NV_FILL_ID_LEN];
    uint8_t got[SE_NV_FILL_ID_LEN];
    uint8_t arm[JRN_REC];
    uint16_t cursor = 0U;
    uint32_t floor = 0U;
    int present = 0;
    const uint32_t cold_time = 1700000000u;

    printf("v10 image\n");
    (void)memset(s_page, 0xff, sizeof(s_page));
    (void)memset(s_page, 0xA5, SE_NV_DWK_LEN);
    s_page[0] = 0xD1;
    (void)memset(s_page + OFF_MAGIC, 0, 3916u - OFF_MAGIC);
    se_put_u32le(s_page + OFF_MAGIC, 0x53454E56u);
    se_put_u16le(s_page + OFF_VER, 10u);
    se_put_u32le(s_page + 38u, SE_NV_FLAG_FILL | SE_NV_FLAG_TIME | SE_NV_FLAG_OTP);
    se_put_u32le(s_page + OFF_TIME, cold_time);
    (void)memset(id, 0xAB, sizeof(id));
    (void)memcpy(s_page + OFF_FILL, id, SE_NV_FILL_ID_LEN);
    se_put_u16le(s_page + OFF_CUR_E, 7u);
    se_put_u16le(s_page + OFF_CUR_D, 9u);
    se_put_u16le(s_page + OFF_BASE_E, 3u);
    se_put_u16le(s_page + OFF_BASE_D, 253u);
    se_put_u16le(s_page + OFF_PAD, 64u);
    se_put_u16le(s_page + OFF_END_E, 3u);
    se_put_u16le(s_page + OFF_END_D, 253u);
    (void)memset(arm, 0, sizeof(arm));
    arm[0] = 0x02u;
    se_put_u16le(arm + 4, 11u);
    se_put_u16le(arm + 6, 300u);
    se_put_u16le(arm + 2, log_crc(arm, JRN_REC));
    (void)memcpy(s_page + LOG_OFF, arm, sizeof(arm));
    TEST_ASSERT_EQ(se_tropic_port_nv_raw_write(s_page, SE_NV_PAGE_SIZE), LT_OK, "plant v10");
    (void)memcpy(s_dwk, s_page, SE_NV_DWK_LEN);
    host_nv_page_write_reset();

    TEST_ASSERT_EQ(se_nv_get_fill_id(got), LT_OK, "v10 fill");
    TEST_ASSERT(memcmp(got, id, sizeof(id)) == 0, "v10 fill id");
    TEST_ASSERT_EQ(se_nv_get_cursor(SE_NV_OTP_ENCRYPT, &cursor), LT_OK, "v10 enc");
    TEST_ASSERT_EQ(cursor, 11u, "provision arm replays over cold");
    TEST_ASSERT_EQ(se_nv_get_cursor(SE_NV_OTP_DECRYPT, &cursor), LT_OK, "v10 dec");
    TEST_ASSERT_EQ(cursor, 300u, "provision arm decrypt");
    TEST_ASSERT_EQ(se_nv_get_time_floor(&floor, &present), LT_OK, "v10 time");
    TEST_ASSERT_EQ(present, 1, "v10 time present");
    TEST_ASSERT_EQ(floor, cold_time, "cold time authoritative");
    TEST_ASSERT_EQ(host_nv_page_write_count(), 0u, "v10 load erased");
    if (dwk_same() != 0) {
        return 1;
    }

    TEST_ASSERT_EQ(se_nv_set_time_floor(cold_time), LT_OK, "v10 equal floor");
    if (region_ff(JRN_OFF, (uint16_t)(LOG_OFF - JRN_OFF)) != 0) {
        return 1;
    }
    TEST_ASSERT_EQ(se_nv_set_time_floor(cold_time + 1u), LT_OK, "v10 append floor");
    TEST_ASSERT_EQ(host_nv_page_write_count(), 0u, "v10 append erased");
    if (load_page() != 0) {
        return 1;
    }
    TEST_ASSERT_EQ(se_u16le(s_page + OFF_VER), 10u, "append left v10 header");
    TEST_ASSERT_EQ(se_u32le(s_page + OFF_TIME), cold_time, "cold time not rewritten");
    TEST_ASSERT_EQ(se_u16le(s_page + OFF_CUR_E), 7u, "cold cursor not rewritten");
    TEST_ASSERT_EQ(s_page[JRN_OFF], 0x13u, "v10 journal type");
    TEST_ASSERT_EQ(s_page[JRN_OFF + 1u], 0u, "v10 journal ordinal");
    TEST_ASSERT_EQ(se_nv_get_time_floor(&floor, &present), LT_OK, "v10 journal time");
    TEST_ASSERT_EQ(floor, cold_time + 1u, "journal floor wins");
    if (dwk_same() != 0) {
        return 1;
    }
    return 0;
}

static int test_cursor_fold(void)
{
    lt_handle_t *h;
    uint8_t id[SE_NV_FILL_ID_LEN];
    uint8_t hash[SE_NV_PEER_HASH_LEN];
    uint16_t base_e = SE_TROPIC_PAD_FIRST;
    uint16_t base_d = (uint16_t)(SE_TROPIC_PAD_FIRST + SE_TROPIC_PAD_HALF);
    uint16_t cursor = 0U;
    uint32_t writes;
    int i;

    printf("cursor fold\n");
    if (reset_page() != 0) {
        return 1;
    }
    TEST_ASSERT_EQ(se_tropic_init_session(), SE_TROPIC_OK, "session");
    h = se_tropic_handle();
    TEST_ASSERT(h != NULL, "handle");
    fill_id(0x44, id);
    TEST_ASSERT_EQ(se_nv_commit_fill(id), LT_OK, "fill");
    TEST_ASSERT_EQ(se_tropic_qkd_arm_halves(h, 1U), LT_OK, "arm");
    TEST_ASSERT_EQ(se_nv_set_time_floor(77U), LT_OK, "time beside cursors");
    TEST_ASSERT_EQ(se_nv_set_cursor(SE_NV_OTP_ENCRYPT, (uint16_t)(base_e + 1u)), LT_OK,
                   "one cursor");
    TEST_ASSERT_EQ(lt_mcounter_init(h, SE_TROPIC_QKD_MCOUNTER_ENCRYPT, (uint32_t)(base_e + 1u)),
                   LT_OK, "sync one step");
    writes = host_nv_page_write_count();
    (void)memset(hash, 0x44, sizeof(hash));
    TEST_ASSERT_EQ(se_nv_peer_add((const uint8_t *)"Bea", 3U, hash, 32U), LT_OK, "peer folds");
    TEST_ASSERT_EQ(host_nv_page_write_count(), writes + 1u, "one cold erase");
    TEST_ASSERT_EQ(se_nv_get_cursor(SE_NV_OTP_ENCRYPT, &cursor), LT_OK, "cursor after peer");
    TEST_ASSERT_EQ(cursor, (uint16_t)(base_e + 1u), "cursor kept");
    {
        uint32_t floor = 0U;
        int present = 0;

        TEST_ASSERT_EQ(se_nv_get_time_floor(&floor, &present), LT_OK, "time after peer");
        TEST_ASSERT_EQ(floor, 77u, "time kept across cold erase");
    }
    if (region_ff(JRN_OFF, (uint16_t)(SE_NV_PAGE_SIZE - JRN_OFF)) != 0) {
        return 1;
    }
    if (dwk_same() != 0) {
        return 1;
    }

    if (reset_page() != 0) {
        return 1;
    }
    fill_id(0x45, id);
    TEST_ASSERT_EQ(se_nv_commit_fill(id), LT_OK, "fill 2");
    TEST_ASSERT_EQ(se_tropic_qkd_arm_halves(h, 1U), LT_OK, "arm 2");
    writes = host_nv_page_write_count();
    for (i = 1; i <= (int)JRN_SLOTS; i++) {
        TEST_ASSERT_EQ(se_nv_set_cursor(SE_NV_OTP_ENCRYPT, (uint16_t)(base_e + i)), LT_OK,
                       "cursor append");
    }
    TEST_ASSERT_EQ(host_nv_page_write_count(), writes, "214 cursors erased");
    TEST_ASSERT_EQ(se_nv_get_cursor(SE_NV_OTP_ENCRYPT, &cursor), LT_OK, "cursor 214");
    TEST_ASSERT_EQ(cursor, (uint16_t)(base_e + JRN_SLOTS), "value 214");
    TEST_ASSERT_EQ(se_nv_set_cursor(SE_NV_OTP_ENCRYPT, (uint16_t)(base_e + JRN_SLOTS + 1u)),
                   SE_TROPIC_LT_TAMPERED, "counters checked before erase");
    TEST_ASSERT_EQ(host_nv_page_write_count(), writes, "rejected fold erased");
    TEST_ASSERT_EQ(se_nv_get_cursor(SE_NV_OTP_ENCRYPT, &cursor), LT_OK, "cursor after reject");
    TEST_ASSERT_EQ(cursor, (uint16_t)(base_e + JRN_SLOTS), "previous cursor stands");
    TEST_ASSERT_EQ(lt_mcounter_init(h, SE_TROPIC_QKD_MCOUNTER_ENCRYPT,
                                    (uint32_t)(base_e + JRN_SLOTS + 1u)),
                   LT_OK, "sync fold cursor");
    TEST_ASSERT_EQ(se_nv_set_cursor(SE_NV_OTP_ENCRYPT, (uint16_t)(base_e + JRN_SLOTS + 1u)), LT_OK,
                   "cursor fold");
    TEST_ASSERT_EQ(host_nv_page_write_count(), writes + 1u, "cursor fold erases once");
    TEST_ASSERT_EQ(se_nv_get_cursor(SE_NV_OTP_ENCRYPT, &cursor), LT_OK, "folded cursor");
    TEST_ASSERT_EQ(cursor, (uint16_t)(base_e + JRN_SLOTS + 1u), "folded value");
    if (load_page() != 0) {
        return 1;
    }
    TEST_ASSERT_EQ(se_u16le(s_page + OFF_CUR_E), (uint16_t)(base_e + JRN_SLOTS + 1u),
                   "cold cursor");
    TEST_ASSERT_EQ(se_u16le(s_page + OFF_VER), 11u, "folded version");
    if (region_ff(JRN_OFF, (uint16_t)(SE_NV_PAGE_SIZE - JRN_OFF)) != 0) {
        return 1;
    }
    if (dwk_same() != 0) {
        return 1;
    }
    se_tropic_deinit_session();
    return 0;
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (host_crypto_init() != 0) {
        return 1;
    }
    printf("=== M: NV journal ===\n");
    if (test_torn() != 0) {
        return 1;
    }
    if (test_provision_keeps_page() != 0) {
        return 1;
    }
    if (test_ninth_provision_refused() != 0) {
        return 1;
    }
    if (test_time_fold() != 0) {
        return 1;
    }
    if (test_cold_update_folds() != 0) {
        return 1;
    }
    if (test_v10() != 0) {
        return 1;
    }
    if (test_cursor_fold() != 0) {
        return 1;
    }
    host_crypto_deinit();
    printf("PASS M\n");
    return 0;
}
