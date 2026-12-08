/**
 * @file    se_nv.c
 * @brief   Plaintext MCU NV at fixed offsets; slice reads, RMW writes
 *
 * Bytes [0,32) are generate-once secure_dwk (Tropic AEAD / PIN / pw hash).
 * The record starts at offset 32 and ends at 3916. A 214-slot journal of
 * 16-byte cursor and TIME-floor records occupies [3920, 7344). The provision
 * tail starts at 7344. Pairing priv and the device SK are only copied when
 * those APIs run. The 8 KB work buffer is the SRAM4 NV page.
 */
#include "se_nv.h"
#include "se_nv_internal.h"
#include "se_le.h"
#include "se_tropic_port.h"
#include "se_tropic_rmem.h"
#include "se_ram.h"
#include <string.h>
#include <wolfssl/wolfcrypt/memory.h>

static uint8_t *s_nv_page; /* se_nv_page_acquire, not the arena */

#define SE_NV_MAGIC   0x53454E56u /* SENV */
#define SE_NV_VERSION 11u
/** v10 pages have an empty journal; cold fields and the provision tail still load. */
#define SE_NV_VERSION_V10 10u

#define SE_NV_PEER_SLOT_LEN (1u + SE_NV_PEER_NAME_MAX + SE_NV_PEER_HASH_LEN + 2u)

#define SE_NV_OFF_MAGIC     32u
#define SE_NV_OFF_VER       36u
#define SE_NV_OFF_FLAGS     38u
#define SE_NV_OFF_TIME      42u
#define SE_NV_OFF_FILL      46u
#define SE_NV_OFF_CUR_E     78u
#define SE_NV_OFF_CUR_D     80u
#define SE_NV_OFF_BASE_E    82u
#define SE_NV_OFF_BASE_D    84u
#define SE_NV_OFF_PAD_PLAIN 86u
#define SE_NV_OFF_END_E     88u
#define SE_NV_OFF_END_D     90u
#define SE_NV_OFF_P_SLOT    92u
#define SE_NV_OFF_P_PUB     93u
#define SE_NV_OFF_NPEER     125u
#define SE_NV_OFF_PEERS     126u
#define SE_NV_OFF_OWNER_LEN 662u
#define SE_NV_OFF_OWNER     664u
#define SE_NV_OFF_MLKEM_LEN 2616u
#define SE_NV_OFF_MLKEM     2618u
#define SE_NV_OFF_PW        3802u
#define SE_NV_OFF_P_PRIV    3850u
#define SE_NV_OFF_SK_LEN    3882u
#define SE_NV_OFF_SK        3884u
#define SE_NV_REC_END       (SE_NV_OFF_SK + SE_NV_DEVICE_SEED_LEN)
#define SE_NV_OPS_LEN       (SE_NV_OFF_OWNER_LEN - SE_NV_OFF_FLAGS)

_Static_assert(SE_NV_OFF_OWNER + SE_NV_OWNER_SPKI_MAX == SE_NV_OFF_MLKEM_LEN,
               "owner capacity does not match NV layout");
_Static_assert(SE_NV_OFF_MLKEM + SE_NV_MLKEM_MAX == SE_NV_OFF_PW,
               "ML-KEM capacity does not match NV layout");
_Static_assert(SE_NV_OFF_PW + SE_NV_PW_HASH_LEN == SE_NV_OFF_P_PRIV,
               "password hash does not end at pairing private key");
_Static_assert(SE_NV_OFF_P_PRIV + SE_NV_PAIRING_KEY_LEN == SE_NV_OFF_SK_LEN,
               "pairing key does not end at seed length");
_Static_assert(SE_NV_DEVICE_SEED_LEN == 32u, "ML-DSA seed must be 32 bytes");

#if SE_NV_REC_END > SE_NV_PAGE_SIZE
#error "NV record does not fit in the flash page"
#endif
#if (SE_NV_OFF_PEERS + SE_NV_PEER_MAX * SE_NV_PEER_SLOT_LEN) != SE_NV_OFF_OWNER_LEN
#error "NV peer table does not end at OWNER_LEN"
#endif
#if (SE_NV_OFF_P_PUB + SE_NV_PAIRING_KEY_LEN) != SE_NV_OFF_NPEER
#error "NV pairing pub does not end at NPEER"
#endif

static uint8_t s_pending_fill[SE_NV_FILL_ID_LEN];
static uint8_t s_pending_valid;
static uint8_t s_ops[SE_NV_OPS_LEN];

static int nv_version_ok(uint16_t ver)
{
    return (ver == SE_NV_VERSION) || (ver == SE_NV_VERSION_V10);
}

static int otp_dir_ok(se_nv_otp_dir_t dir)
{
    return (dir == SE_NV_OTP_ENCRYPT) || (dir == SE_NV_OTP_DECRYPT);
}

static uint16_t *cursor_field(se_nv_state_t *st, se_nv_otp_dir_t dir)
{
    return (dir == SE_NV_OTP_DECRYPT) ? &st->cursor_decrypt : &st->cursor_encrypt;
}

static int slice_blank(const uint8_t *p, uint16_t len)
{
    uint16_t i;

    for (i = 0U; i < len; i++) {
        if (p[i] != 0xffu) {
            return 0;
        }
    }
    return 1;
}

static void nv_work_wipe(void)
{
    s_nv_page = NULL;
    se_nv_page_release();
    wc_ForceZero(s_ops, sizeof(s_ops));
}

/** 0 = empty, 1 = present, TAMPERED = bad version/length. */
static lt_ret_t nv_rec_present(int *present)
{
    uint8_t hdr[6];
    uint16_t ver;
    lt_ret_t ret;

    if (present == NULL) {
        return LT_PARAM_ERR;
    }
    *present = 0;
    ret = se_tropic_port_nv_slice_read(SE_NV_OFF_MAGIC, hdr, (uint16_t)sizeof(hdr));
    if (ret != LT_OK) {
        return ret;
    }
    if (slice_blank(hdr, (uint16_t)sizeof(hdr)) != 0) {
        return LT_OK;
    }
    if (se_u32le(hdr) != SE_NV_MAGIC) {
        return LT_OK;
    }
    ver = se_u16le(hdr + 4);
    if (nv_version_ok(ver) == 0) {
        return SE_TROPIC_LT_TAMPERED;
    }
    *present = 1;
    return LT_OK;
}

static lt_ret_t nv_read_u16(uint16_t off, uint16_t *out)
{
    uint8_t b[2];
    lt_ret_t ret;

    if (out == NULL) {
        return LT_PARAM_ERR;
    }
    ret = se_tropic_port_nv_slice_read(off, b, 2U);
    if (ret != LT_OK) {
        return ret;
    }
    *out = se_u16le(b);
    return LT_OK;
}

static lt_ret_t nv_read_u32(uint16_t off, uint32_t *out)
{
    uint8_t b[4];
    lt_ret_t ret;

    if (out == NULL) {
        return LT_PARAM_ERR;
    }
    ret = se_tropic_port_nv_slice_read(off, b, 4U);
    if (ret != LT_OK) {
        return ret;
    }
    *out = se_u32le(b);
    return LT_OK;
}

static void pack_ops(const se_nv_state_t *in, uint8_t *page)
{
    uint8_t *p;
    uint8_t i;

    se_put_u32le(page + SE_NV_OFF_FLAGS, in->flags);
    se_put_u32le(page + SE_NV_OFF_TIME, in->time_floor);
    (void)memcpy(page + SE_NV_OFF_FILL, in->fill_id, SE_NV_FILL_ID_LEN);
    se_put_u16le(page + SE_NV_OFF_CUR_E, in->cursor_encrypt);
    se_put_u16le(page + SE_NV_OFF_CUR_D, in->cursor_decrypt);
    se_put_u16le(page + SE_NV_OFF_BASE_E, in->base_encrypt);
    se_put_u16le(page + SE_NV_OFF_BASE_D, in->base_decrypt);
    se_put_u16le(page + SE_NV_OFF_PAD_PLAIN, in->pad_plain);
    se_put_u16le(page + SE_NV_OFF_END_E, in->end_encrypt);
    se_put_u16le(page + SE_NV_OFF_END_D, in->end_decrypt);
    page[SE_NV_OFF_P_SLOT] = in->pairing_slot;
    (void)memcpy(page + SE_NV_OFF_P_PUB, in->pairing_pub, SE_NV_PAIRING_KEY_LEN);
    page[SE_NV_OFF_NPEER] = in->peer_count;
    p = page + SE_NV_OFF_PEERS;
    for (i = 0U; i < SE_NV_PEER_MAX; i++) {
        p[0] = in->peers[i].name_len;
        (void)memcpy(p + 1u, in->peers[i].name, SE_NV_PEER_NAME_MAX);
        (void)memcpy(p + 1u + SE_NV_PEER_NAME_MAX, in->peers[i].hash, SE_NV_PEER_HASH_LEN);
        se_put_u16le(p + 1u + SE_NV_PEER_NAME_MAX + SE_NV_PEER_HASH_LEN, in->peers[i].pad_plain);
        p += SE_NV_PEER_SLOT_LEN;
    }
}

static lt_ret_t unpack_ops(const uint8_t *ops, se_nv_state_t *out)
{
    const uint8_t *p;
    uint8_t i;
    uint8_t nlen;

    (void)memset(out, 0, sizeof(*out));
    out->flags = se_u32le(ops + (SE_NV_OFF_FLAGS - SE_NV_OFF_FLAGS));
    out->time_floor = se_u32le(ops + (SE_NV_OFF_TIME - SE_NV_OFF_FLAGS));
    (void)memcpy(out->fill_id, ops + (SE_NV_OFF_FILL - SE_NV_OFF_FLAGS), SE_NV_FILL_ID_LEN);
    out->cursor_encrypt = se_u16le(ops + (SE_NV_OFF_CUR_E - SE_NV_OFF_FLAGS));
    out->cursor_decrypt = se_u16le(ops + (SE_NV_OFF_CUR_D - SE_NV_OFF_FLAGS));
    out->base_encrypt = se_u16le(ops + (SE_NV_OFF_BASE_E - SE_NV_OFF_FLAGS));
    out->base_decrypt = se_u16le(ops + (SE_NV_OFF_BASE_D - SE_NV_OFF_FLAGS));
    out->pad_plain = se_u16le(ops + (SE_NV_OFF_PAD_PLAIN - SE_NV_OFF_FLAGS));
    out->end_encrypt = se_u16le(ops + (SE_NV_OFF_END_E - SE_NV_OFF_FLAGS));
    out->end_decrypt = se_u16le(ops + (SE_NV_OFF_END_D - SE_NV_OFF_FLAGS));
    out->pairing_slot = ops[SE_NV_OFF_P_SLOT - SE_NV_OFF_FLAGS];
    (void)memcpy(out->pairing_pub, ops + (SE_NV_OFF_P_PUB - SE_NV_OFF_FLAGS),
                 SE_NV_PAIRING_KEY_LEN);
    out->peer_count = ops[SE_NV_OFF_NPEER - SE_NV_OFF_FLAGS];
    if (out->peer_count > SE_NV_PEER_MAX) {
        return SE_TROPIC_LT_TAMPERED;
    }
    p = ops + (SE_NV_OFF_PEERS - SE_NV_OFF_FLAGS);
    for (i = 0U; i < SE_NV_PEER_MAX; i++) {
        nlen = p[0];
        if (nlen > SE_NV_PEER_NAME_MAX) {
            return SE_TROPIC_LT_TAMPERED;
        }
        if (i < out->peer_count) {
            if (se_nv_peer_name_ok(p + 1u, nlen) == 0) {
                return SE_TROPIC_LT_TAMPERED;
            }
            if (se_u16le(p + 1u + SE_NV_PEER_NAME_MAX + SE_NV_PEER_HASH_LEN) == 0U) {
                return SE_TROPIC_LT_TAMPERED;
            }
        } else if (nlen != 0U) {
            return SE_TROPIC_LT_TAMPERED;
        }
        out->peers[i].name_len = nlen;
        (void)memcpy(out->peers[i].name, p + 1u, SE_NV_PEER_NAME_MAX);
        (void)memcpy(out->peers[i].hash, p + 1u + SE_NV_PEER_NAME_MAX, SE_NV_PEER_HASH_LEN);
        out->peers[i].pad_plain = se_u16le(p + 1u + SE_NV_PEER_NAME_MAX + SE_NV_PEER_HASH_LEN);
        p += SE_NV_PEER_SLOT_LEN;
    }
    return LT_OK;
}

/* Tail after the reserved record. 16-byte program units. One provision is
 * 48 + 16 + 16 + 16 = 96 bytes, and 848 / 96 = 8 with no room for a ninth. */
#define SE_NV_LOG_OFF      7344u /* fixed eight-fill tail; bytes after seed are reserved */
#if SE_NV_REC_END > SE_NV_LOG_OFF
#error "NV record overlaps the provision log"
#endif
#define SE_NV_LOG_FILL_LEN 48u
#define SE_NV_LOG_STEP_LEN 16u
#define SE_NV_LOG_FILL     0x01u
#define SE_NV_LOG_ARM      0x02u
#define SE_NV_LOG_PAD      0x03u
#define SE_NV_LOG_ENDS     0x04u

#if (SE_NV_PAGE_SIZE - SE_NV_LOG_OFF) < (8u * (SE_NV_LOG_FILL_LEN + 3u * SE_NV_LOG_STEP_LEN))
#error "NV provision log holds fewer than 8 fills"
#endif
#if (SE_NV_PAGE_SIZE - SE_NV_LOG_OFF) >= (9u * (SE_NV_LOG_FILL_LEN + 3u * SE_NV_LOG_STEP_LEN))
#error "NV provision log must refuse a 9th fill"
#endif

/* First 16-byte boundary after the cold record, through the provision tail.
 * 3424 bytes = 214 records. Cursor and TIME updates append here. */
#define SE_NV_JRN_OFF     3920u
#define SE_NV_JRN_END     SE_NV_LOG_OFF
#define SE_NV_JRN_REC_LEN 16u
#define SE_NV_JRN_CUR_E   0x11u
#define SE_NV_JRN_CUR_D   0x12u
#define SE_NV_JRN_TIME    0x13u

_Static_assert(SE_NV_REC_END == 3916u, "cold record end moved");
_Static_assert(((SE_NV_REC_END + 15u) & ~15u) == SE_NV_JRN_OFF,
               "journal is not the first 16-byte boundary after the cold record");
_Static_assert((SE_NV_JRN_OFF % 16u) == 0u, "journal is not 16-byte aligned");
_Static_assert(SE_NV_JRN_END == 7344u, "journal must end at the provision log");
_Static_assert(((SE_NV_JRN_END - SE_NV_JRN_OFF) % SE_NV_JRN_REC_LEN) == 0u,
               "journal length is not a whole number of records");
_Static_assert((SE_NV_JRN_END - SE_NV_JRN_OFF) / SE_NV_JRN_REC_LEN == 214u,
               "journal must hold 214 records");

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

static uint16_t log_len(uint8_t type)
{
    if (type == SE_NV_LOG_FILL) {
        return SE_NV_LOG_FILL_LEN;
    }
    if ((type == SE_NV_LOG_ARM) || (type == SE_NV_LOG_PAD) || (type == SE_NV_LOG_ENDS)) {
        return SE_NV_LOG_STEP_LEN;
    }
    return 0U;
}

static void log_apply(se_nv_state_t *st, const uint8_t *slot, uint8_t type)
{
    if (st == NULL) {
        return;
    }
    if (type == SE_NV_LOG_FILL) {
        (void)memcpy(st->fill_id, slot + 4, SE_NV_FILL_ID_LEN);
        st->cursor_encrypt = 0U;
        st->cursor_decrypt = 0U;
        st->base_encrypt = 0U;
        st->base_decrypt = 0U;
        st->end_encrypt = 0U;
        st->end_decrypt = 0U;
        st->pad_plain = 0U;
        st->flags |= SE_NV_FLAG_FILL;
        st->flags &= ~SE_NV_FLAG_OTP;
    } else if (type == SE_NV_LOG_ARM) {
        uint16_t base_e = se_u16le(slot + 4);
        uint16_t base_d = se_u16le(slot + 6);

        st->base_encrypt = base_e;
        st->base_decrypt = base_d;
        st->cursor_encrypt = base_e;
        st->cursor_decrypt = base_d;
        st->end_encrypt = base_e;
        st->end_decrypt = base_d;
        st->flags |= SE_NV_FLAG_OTP;
    } else if (type == SE_NV_LOG_PAD) {
        st->pad_plain = se_u16le(slot + 4);
    } else {
        st->end_encrypt = se_u16le(slot + 4);
        st->end_decrypt = se_u16le(slot + 6);
    }
}

/**
 * Replay complete slots. @p open is 1 when the next byte is still erased.
 * @p nfill receives the number of CRC-good FILL records before the first gap.
 */
static lt_ret_t log_walk(se_nv_state_t *st, uint16_t *append_at, int *open, uint8_t *nfill)
{
    uint16_t off = SE_NV_LOG_OFF;

    if (append_at != NULL) {
        *append_at = off;
    }
    if (open != NULL) {
        *open = 0;
    }
    if (nfill != NULL) {
        *nfill = 0U;
    }
    while ((uint32_t)off + SE_NV_LOG_STEP_LEN <= SE_NV_PAGE_SIZE) {
        uint8_t slot[SE_NV_LOG_FILL_LEN];
        uint16_t len;
        uint8_t type;
        lt_ret_t ret;

        ret = se_tropic_port_nv_slice_read(off, slot, SE_NV_LOG_STEP_LEN);
        if (ret != LT_OK) {
            return ret;
        }
        if (slot[0] == 0xffu) {
            if (append_at != NULL) {
                *append_at = off;
            }
            if (open != NULL) {
                *open = 1;
            }
            return LT_OK;
        }
        type = slot[0];
        len = log_len(type);
        if ((len == 0U) || ((uint32_t)off + (uint32_t)len > SE_NV_PAGE_SIZE)) {
            return LT_OK;
        }
        if (len > SE_NV_LOG_STEP_LEN) {
            ret = se_tropic_port_nv_slice_read(off, slot, len);
            if (ret != LT_OK) {
                return ret;
            }
        }
        if (se_u16le(slot + 2) != log_crc(slot, len)) {
            return LT_OK;
        }
        if ((nfill != NULL) && (type == SE_NV_LOG_FILL)) {
            *nfill = (uint8_t)(*nfill + 1U);
        }
        log_apply(st, slot, type);
        off = (uint16_t)(off + len);
    }
    return LT_OK;
}

static lt_ret_t log_program_at(uint16_t at, const uint8_t *slot, uint16_t len)
{
    uint8_t wrote[SE_NV_LOG_FILL_LEN];
    lt_ret_t ret;

    ret = se_tropic_port_nv_program(at, slot, len);
    if (ret != LT_OK) {
        return ret;
    }
    ret = se_tropic_port_nv_slice_read(at, wrote, len);
    if ((ret != LT_OK) || (memcmp(wrote, slot, len) != 0)) {
        return LT_FAIL;
    }
    return LT_OK;
}

static lt_ret_t log_append(const uint8_t *slot, uint16_t len)
{
    uint16_t at = 0U;
    int open = 0;
    lt_ret_t ret;

    ret = log_walk(NULL, &at, &open, NULL);
    if (ret != LT_OK) {
        return ret;
    }
    if ((open == 0) || ((uint32_t)at + (uint32_t)len > SE_NV_PAGE_SIZE)) {
        return LT_FAIL;
    }
    return log_program_at(at, slot, len);
}

static void log_seal(uint8_t *slot, uint16_t len)
{
    se_put_u16le(slot + 2, log_crc(slot, len));
}

static lt_ret_t log_append_fill(const uint8_t fill_id[SE_NV_FILL_ID_LEN])
{
    uint8_t slot[SE_NV_LOG_FILL_LEN];
    lt_ret_t ret;

    (void)memset(slot, 0, sizeof(slot));
    slot[0] = SE_NV_LOG_FILL;
    (void)memcpy(slot + 4, fill_id, SE_NV_FILL_ID_LEN);
    log_seal(slot, SE_NV_LOG_FILL_LEN);
    ret = log_append(slot, SE_NV_LOG_FILL_LEN);
    wc_ForceZero(slot, sizeof(slot));
    return ret;
}

static lt_ret_t log_append_arm(uint16_t base_e, uint16_t base_d)
{
    uint8_t slot[SE_NV_LOG_STEP_LEN];

    (void)memset(slot, 0, sizeof(slot));
    slot[0] = SE_NV_LOG_ARM;
    se_put_u16le(slot + 4, base_e);
    se_put_u16le(slot + 6, base_d);
    log_seal(slot, SE_NV_LOG_STEP_LEN);
    return log_append(slot, SE_NV_LOG_STEP_LEN);
}

static lt_ret_t log_append_pad(uint16_t pad_plain)
{
    uint8_t slot[SE_NV_LOG_STEP_LEN];

    (void)memset(slot, 0, sizeof(slot));
    slot[0] = SE_NV_LOG_PAD;
    se_put_u16le(slot + 4, pad_plain);
    log_seal(slot, SE_NV_LOG_STEP_LEN);
    return log_append(slot, SE_NV_LOG_STEP_LEN);
}

static lt_ret_t log_append_ends(uint16_t end_e, uint16_t end_d)
{
    uint8_t slot[SE_NV_LOG_STEP_LEN];

    (void)memset(slot, 0, sizeof(slot));
    slot[0] = SE_NV_LOG_ENDS;
    se_put_u16le(slot + 4, end_e);
    se_put_u16le(slot + 6, end_d);
    log_seal(slot, SE_NV_LOG_STEP_LEN);
    return log_append(slot, SE_NV_LOG_STEP_LEN);
}

/**
 * Journal record (16 bytes). CRC matches the provision log (bytes 2..3 skipped):
 *   [0]    type: encrypt cursor, decrypt cursor, or time floor
 *   [1]    fill ordinal (count of FILL records in the provision tail; 0 if none)
 *   [2..3] CRC
 *   [4..5] cursor, or [4..7] unix time
 *   rest   0
 * A failed CRC stops the walk. The previous record stands; the page is not rewritten.
 */
static int jrn_type_ok(uint8_t type)
{
    return (type == SE_NV_JRN_CUR_E) || (type == SE_NV_JRN_CUR_D) || (type == SE_NV_JRN_TIME);
}

static void jrn_apply(se_nv_state_t *st, const uint8_t *slot)
{
    if (slot[0] == SE_NV_JRN_CUR_E) {
        st->cursor_encrypt = se_u16le(slot + 4);
    } else if (slot[0] == SE_NV_JRN_CUR_D) {
        st->cursor_decrypt = se_u16le(slot + 4);
    } else if (slot[0] == SE_NV_JRN_TIME) {
        st->time_floor = se_u32le(slot + 4);
        st->flags |= SE_NV_FLAG_TIME;
    }
}

/**
 * Walk journal records. @p open is 1 when a blank slot remains.
 * @p torn is 1 when a programmed record fails CRC; later slots are left alone.
 * Only records whose ordinal equals @p ordinal are applied to @p st.
 */
static lt_ret_t jrn_walk(se_nv_state_t *st, uint8_t ordinal, uint16_t *append_at, int *open,
                         int *torn)
{
    uint16_t off = SE_NV_JRN_OFF;

    if (append_at != NULL) {
        *append_at = off;
    }
    if (open != NULL) {
        *open = 0;
    }
    if (torn != NULL) {
        *torn = 0;
    }
    while ((uint32_t)off + SE_NV_JRN_REC_LEN <= SE_NV_JRN_END) {
        uint8_t slot[SE_NV_JRN_REC_LEN];
        lt_ret_t ret;

        ret = se_tropic_port_nv_slice_read(off, slot, SE_NV_JRN_REC_LEN);
        if (ret != LT_OK) {
            return ret;
        }
        if (slice_blank(slot, SE_NV_JRN_REC_LEN) != 0) {
            if (append_at != NULL) {
                *append_at = off;
            }
            if (open != NULL) {
                *open = 1;
            }
            return LT_OK;
        }
        if ((jrn_type_ok(slot[0]) == 0) ||
            (se_u16le(slot + 2) != log_crc(slot, SE_NV_JRN_REC_LEN))) {
            if (torn != NULL) {
                *torn = 1;
            }
            return LT_OK;
        }
        if ((st != NULL) && (slot[1] == ordinal)) {
            jrn_apply(st, slot);
        }
        off = (uint16_t)(off + SE_NV_JRN_REC_LEN);
    }
    return LT_OK;
}

static lt_ret_t jrn_used(int *used)
{
    uint8_t b = 0xffu;
    lt_ret_t ret;

    if (used == NULL) {
        return LT_PARAM_ERR;
    }
    *used = 0;
    ret = se_tropic_port_nv_slice_read(SE_NV_JRN_OFF, &b, 1U);
    if (ret != LT_OK) {
        return ret;
    }
    *used = (b != 0xffu) ? 1 : 0;
    return LT_OK;
}

static lt_ret_t jrn_program(uint16_t at, uint8_t type, uint8_t ordinal, uint32_t value, int is_time)
{
    uint8_t slot[SE_NV_JRN_REC_LEN];

    (void)memset(slot, 0, sizeof(slot));
    slot[0] = type;
    slot[1] = ordinal;
    if (is_time != 0) {
        se_put_u32le(slot + 4, value);
    } else {
        se_put_u16le(slot + 4, (uint16_t)value);
    }
    log_seal(slot, SE_NV_JRN_REC_LEN);
    return log_program_at(at, slot, SE_NV_JRN_REC_LEN);
}

/**
 * Append one journal record.
 * @p full is set when every slot is occupied; the caller folds and nothing is programmed.
 * A torn record returns LT_FAIL and leaves the page unchanged.
 */
static lt_ret_t jrn_append(uint8_t type, uint8_t ordinal, uint32_t value, int is_time, int *full)
{
    uint16_t at = 0U;
    int open = 0;
    int torn = 0;
    lt_ret_t ret;

    if (full != NULL) {
        *full = 0;
    }
    ret = jrn_walk(NULL, 0U, &at, &open, &torn);
    if (ret != LT_OK) {
        return ret;
    }
    if (torn != 0) {
        return LT_FAIL;
    }
    if (open == 0) {
        if (full != NULL) {
            *full = 1;
        }
        return LT_OK;
    }
    return jrn_program(at, type, ordinal, value, is_time);
}

/** Append, or fold @p st into the cold record when the journal has no free slot. */
static lt_ret_t jrn_append_or_fold(const se_nv_state_t *st, uint8_t type, uint32_t value, int is_time)
{
    uint8_t ordinal = 0U;
    int full = 0;
    lt_ret_t ret;

    ret = log_walk(NULL, NULL, NULL, &ordinal);
    if (ret != LT_OK) {
        return ret;
    }
    ret = jrn_append(type, ordinal, value, is_time, &full);
    if ((ret != LT_OK) || (full == 0)) {
        return ret;
    }
    return se_nv_store(st);
}

static void rec_init(uint8_t *page)
{
    (void)memset(page + SE_NV_OFF_MAGIC, 0, SE_NV_REC_END - SE_NV_OFF_MAGIC);
    se_put_u32le(page + SE_NV_OFF_MAGIC, SE_NV_MAGIC);
    se_put_u16le(page + SE_NV_OFF_VER, SE_NV_VERSION);
}

/** Copy replayed provision and journal state into the cold record. Commit clears both tails. */
static lt_ret_t nv_fold_log(void)
{
    se_nv_state_t st;
    uint16_t at = 0U;
    int open = 0;
    int journal = 0;
    lt_ret_t ret;

    ret = log_walk(NULL, &at, &open, NULL);
    if (ret != LT_OK) {
        return ret;
    }
    ret = jrn_used(&journal);
    if (ret != LT_OK) {
        return ret;
    }
    if ((open != 0) && (at == SE_NV_LOG_OFF) && (journal == 0)) {
        return LT_OK;
    }
    ret = se_nv_load(&st);
    if (ret != LT_OK) {
        return ret;
    }
    pack_ops(&st, s_nv_page);
    return LT_OK;
}

static lt_ret_t nv_begin_write(void)
{
    uint8_t dwk[SE_NV_DWK_LEN];
    lt_ret_t ret;

    ret = se_tropic_port_dwk(dwk);
    wc_ForceZero(dwk, sizeof(dwk));
    if (ret != LT_OK) {
        return ret;
    }
    s_nv_page = se_nv_page_acquire();
    if (s_nv_page == NULL) {
        return LT_FAIL;
    }
    ret = se_tropic_port_nv_page_read(s_nv_page);
    if (ret != LT_OK) {
        nv_work_wipe();
        return ret;
    }
    if ((slice_blank(s_nv_page + SE_NV_OFF_MAGIC, 6U) != 0) ||
        (se_u32le(s_nv_page + SE_NV_OFF_MAGIC) != SE_NV_MAGIC)) {
        rec_init(s_nv_page);
    } else if (nv_version_ok(se_u16le(s_nv_page + SE_NV_OFF_VER)) == 0) {
        nv_work_wipe();
        return SE_TROPIC_LT_TAMPERED;
    }
    se_put_u16le(s_nv_page + SE_NV_OFF_VER, SE_NV_VERSION);
    ret = nv_fold_log();
    if (ret != LT_OK) {
        nv_work_wipe();
        return ret;
    }
    return LT_OK;
}

static lt_ret_t nv_commit_write(void)
{
    uint32_t flags;
    lt_ret_t ret;

    flags = se_u32le(s_nv_page + SE_NV_OFF_FLAGS);
    if ((flags & SE_NV_FLAG_OTP) != 0U) {
        ret = se_tropic_nv_counters_match(se_u16le(s_nv_page + SE_NV_OFF_CUR_E),
                                          se_u16le(s_nv_page + SE_NV_OFF_CUR_D),
                                          se_u16le(s_nv_page + SE_NV_OFF_END_E),
                                          se_u16le(s_nv_page + SE_NV_OFF_END_D));
        if (ret != LT_OK) {
            nv_work_wipe();
            return ret;
        }
    }
    (void)memset(s_nv_page + SE_NV_JRN_OFF, 0xff, SE_NV_PAGE_SIZE - SE_NV_JRN_OFF);
    ret = se_tropic_port_nv_page_write(s_nv_page);
    nv_work_wipe();
    return ret;
}

/** Begin, run @p fn against {@code s_nv_page}, commit. Wipes the page on @p fn failure. */
static lt_ret_t nv_mutate(lt_ret_t (*fn)(void *), void *ctx)
{
    lt_ret_t ret;

    ret = nv_begin_write();
    if (ret != LT_OK) {
        return ret;
    }
    ret = fn(ctx);
    if (ret != LT_OK) {
        nv_work_wipe();
        return ret;
    }
    return nv_commit_write();
}

static lt_ret_t nv_pack_ops_cb(void *ctx)
{
    pack_ops((const se_nv_state_t *)ctx, s_nv_page);
    return LT_OK;
}

typedef struct {
    const se_nv_state_t *st;
    const uint8_t *priv;
} nv_pairing_ctx_t;

static lt_ret_t nv_pack_pairing_cb(void *ctx)
{
    const nv_pairing_ctx_t *c = ctx;

    pack_ops(c->st, s_nv_page);
    if (c->priv != NULL) {
        (void)memcpy(s_nv_page + SE_NV_OFF_P_PRIV, c->priv, SE_NV_PAIRING_KEY_LEN);
    } else {
        wc_ForceZero(s_nv_page + SE_NV_OFF_P_PRIV, SE_NV_PAIRING_KEY_LEN);
    }
    return LT_OK;
}

typedef struct {
    const uint8_t *spki;
    uint16_t spki_len;
    const uint8_t *pw_hash;
} nv_owner_ctx_t;

static lt_ret_t nv_set_owner_cb(void *ctx)
{
    const nv_owner_ctx_t *c = ctx;

    (void)memset(s_nv_page + SE_NV_OFF_OWNER, 0, SE_NV_OWNER_SPKI_MAX);
    se_put_u16le(s_nv_page + SE_NV_OFF_OWNER_LEN, c->spki_len);
    (void)memcpy(s_nv_page + SE_NV_OFF_OWNER, c->spki, c->spki_len);
    (void)memcpy(s_nv_page + SE_NV_OFF_PW, c->pw_hash, SE_NV_PW_HASH_LEN);
    return LT_OK;
}

typedef struct {
    const uint8_t *der;
    uint16_t len;
} nv_blob_ctx_t;

static lt_ret_t nv_set_sk_cb(void *ctx)
{
    const nv_blob_ctx_t *c = ctx;

    (void)memset(s_nv_page + SE_NV_OFF_SK, 0, SE_NV_DEVICE_SEED_LEN);
    se_put_u16le(s_nv_page + SE_NV_OFF_SK_LEN, c->len);
    (void)memcpy(s_nv_page + SE_NV_OFF_SK, c->der, c->len);
    return LT_OK;
}

static lt_ret_t nv_set_mlkem_cb(void *ctx)
{
    const nv_blob_ctx_t *c = ctx;

    se_put_u16le(s_nv_page + SE_NV_OFF_MLKEM_LEN, c->len);
    (void)memcpy(s_nv_page + SE_NV_OFF_MLKEM, c->der, SE_NV_MLKEM_MAX);
    return LT_OK;
}

static lt_ret_t nv_clear_except_pairing_cb(void *ctx)
{
    uint8_t slot;
    uint8_t pub[SE_NV_PAIRING_KEY_LEN];
    uint8_t priv[SE_NV_PAIRING_KEY_LEN];
    uint32_t flags;
    int keep;

    (void)ctx;
    flags = se_u32le(s_nv_page + SE_NV_OFF_FLAGS);
    keep = ((flags & SE_NV_FLAG_PAIRING) != 0U) ? 1 : 0;
    slot = s_nv_page[SE_NV_OFF_P_SLOT];
    (void)memcpy(pub, s_nv_page + SE_NV_OFF_P_PUB, sizeof(pub));
    (void)memcpy(priv, s_nv_page + SE_NV_OFF_P_PRIV, sizeof(priv));
    rec_init(s_nv_page);
    if (keep != 0) {
        s_nv_page[SE_NV_OFF_P_SLOT] = slot;
        (void)memcpy(s_nv_page + SE_NV_OFF_P_PUB, pub, sizeof(pub));
        (void)memcpy(s_nv_page + SE_NV_OFF_P_PRIV, priv, sizeof(priv));
        se_put_u32le(s_nv_page + SE_NV_OFF_FLAGS, SE_NV_FLAG_PAIRING);
    }
    wc_ForceZero(priv, sizeof(priv));
    return LT_OK;
}

static int nv_has_u16(uint16_t off, uint16_t min, uint16_t max)
{
    uint16_t len = 0U;
    int present = 0;

    if ((nv_rec_present(&present) != LT_OK) || (present == 0)) {
        return 0;
    }
    if (nv_read_u16(off, &len) != LT_OK) {
        return 0;
    }
    return ((len >= min) && (len <= max)) ? 1 : 0;
}

lt_ret_t se_nv_load(se_nv_state_t *out)
{
    int present = 0;
    uint8_t fills = 0U;
    lt_ret_t ret;

    if (out == NULL) {
        return LT_PARAM_ERR;
    }
    (void)memset(out, 0, sizeof(*out));
    ret = nv_rec_present(&present);
    if (ret != LT_OK) {
        return ret;
    }
    if (present != 0) {
        ret = se_tropic_port_nv_slice_read(SE_NV_OFF_FLAGS, s_ops, SE_NV_OPS_LEN);
        if (ret != LT_OK) {
            wc_ForceZero(s_ops, sizeof(s_ops));
            return ret;
        }
        ret = unpack_ops(s_ops, out);
        wc_ForceZero(s_ops, sizeof(s_ops));
        if (ret != LT_OK) {
            return ret;
        }
    }
    ret = log_walk(out, NULL, NULL, &fills);
    if (ret != LT_OK) {
        return ret;
    }
    /* Journal records from an older fill stay in flash and are not applied. */
    return jrn_walk(out, fills, NULL, NULL, NULL);
}

lt_ret_t se_nv_store(const se_nv_state_t *in)
{
    if (in == NULL) {
        return LT_PARAM_ERR;
    }
    return nv_mutate(nv_pack_ops_cb, (void *)in);
}

int se_nv_have_fill(void)
{
    se_nv_state_t st;

    if (se_nv_load(&st) != LT_OK) {
        return 0;
    }
    return ((st.flags & SE_NV_FLAG_FILL) != 0U) ? 1 : 0;
}

lt_ret_t se_nv_get_fill_id(uint8_t out[SE_NV_FILL_ID_LEN])
{
    se_nv_state_t st;
    lt_ret_t ret;

    if (out == NULL) {
        return LT_PARAM_ERR;
    }
    ret = se_nv_load(&st);
    if (ret != LT_OK) {
        return ret;
    }
    if ((st.flags & SE_NV_FLAG_FILL) == 0U) {
        return LT_FAIL;
    }
    (void)memcpy(out, st.fill_id, SE_NV_FILL_ID_LEN);
    return LT_OK;
}

lt_ret_t se_nv_get_cursor(se_nv_otp_dir_t dir, uint16_t *cursor)
{
    se_nv_state_t st;
    lt_ret_t ret;

    if ((cursor == NULL) || (otp_dir_ok(dir) == 0)) {
        return LT_PARAM_ERR;
    }
    ret = se_nv_load(&st);
    if (ret != LT_OK) {
        return ret;
    }
    if (((st.flags & SE_NV_FLAG_FILL) == 0U) || ((st.flags & SE_NV_FLAG_OTP) == 0U)) {
        return LT_FAIL;
    }
    *cursor = *cursor_field(&st, dir);
    return LT_OK;
}

lt_ret_t se_nv_commit_fill(const uint8_t fill_id[SE_NV_FILL_ID_LEN])
{
    if (fill_id == NULL) {
        return LT_PARAM_ERR;
    }
    se_nv_pending_fill_clear();
    return log_append_fill(fill_id);
}

lt_ret_t se_nv_set_pad_plain(uint16_t pad_plain)
{
    se_nv_state_t st;
    lt_ret_t ret;

    if (pad_plain == 0U) {
        return LT_PARAM_ERR;
    }
    ret = se_nv_load(&st);
    if (ret != LT_OK) {
        return ret;
    }
    if ((st.flags & SE_NV_FLAG_FILL) == 0U) {
        return LT_FAIL;
    }
    return log_append_pad(pad_plain);
}

lt_ret_t se_nv_get_pad_plain(uint16_t *pad_plain)
{
    se_nv_state_t st;
    lt_ret_t ret;

    if (pad_plain == NULL) {
        return LT_PARAM_ERR;
    }
    *pad_plain = 0U;
    ret = se_nv_load(&st);
    if (ret != LT_OK) {
        return ret;
    }
    if (((st.flags & SE_NV_FLAG_FILL) == 0U) || (st.pad_plain == 0U)) {
        return LT_FAIL;
    }
    *pad_plain = st.pad_plain;
    return LT_OK;
}

lt_ret_t se_nv_arm_otp_cursors(uint16_t base_encrypt, uint16_t base_decrypt)
{
    se_nv_state_t st;
    lt_ret_t ret;

    if (base_encrypt == base_decrypt) {
        return LT_PARAM_ERR;
    }
    ret = se_nv_load(&st);
    if (ret != LT_OK) {
        return ret;
    }
    if ((st.flags & SE_NV_FLAG_FILL) == 0U) {
        return LT_FAIL;
    }
    return log_append_arm(base_encrypt, base_decrypt);
}

lt_ret_t se_nv_get_otp_bases(uint16_t *base_encrypt, uint16_t *base_decrypt)
{
    se_nv_state_t st;
    lt_ret_t ret;

    if ((base_encrypt == NULL) || (base_decrypt == NULL)) {
        return LT_PARAM_ERR;
    }
    ret = se_nv_load(&st);
    if (ret != LT_OK) {
        return ret;
    }
    if (((st.flags & SE_NV_FLAG_FILL) == 0U) || ((st.flags & SE_NV_FLAG_OTP) == 0U)) {
        return LT_FAIL;
    }
    *base_encrypt = st.base_encrypt;
    *base_decrypt = st.base_decrypt;
    return LT_OK;
}

lt_ret_t se_nv_set_cursor(se_nv_otp_dir_t dir, uint16_t cursor)
{
    se_nv_state_t st;
    lt_ret_t ret;

    if (otp_dir_ok(dir) == 0) {
        return LT_PARAM_ERR;
    }
    ret = se_nv_load(&st);
    if (ret != LT_OK) {
        return ret;
    }
    if (((st.flags & SE_NV_FLAG_FILL) == 0U) || ((st.flags & SE_NV_FLAG_OTP) == 0U)) {
        return LT_FAIL;
    }
    *cursor_field(&st, dir) = cursor;
    return jrn_append_or_fold(&st, (dir == SE_NV_OTP_DECRYPT) ? SE_NV_JRN_CUR_D : SE_NV_JRN_CUR_E,
                              (uint32_t)cursor, 0);
}

lt_ret_t se_nv_get_otp_end(se_nv_otp_dir_t dir, uint16_t *end)
{
    se_nv_state_t st;
    lt_ret_t ret;

    if ((end == NULL) || (otp_dir_ok(dir) == 0)) {
        return LT_PARAM_ERR;
    }
    ret = se_nv_load(&st);
    if (ret != LT_OK) {
        return ret;
    }
    if (((st.flags & SE_NV_FLAG_FILL) == 0U) || ((st.flags & SE_NV_FLAG_OTP) == 0U)) {
        return LT_FAIL;
    }
    *end = (dir == SE_NV_OTP_DECRYPT) ? st.end_decrypt : st.end_encrypt;
    return LT_OK;
}

lt_ret_t se_nv_set_otp_ends(uint16_t end_encrypt, uint16_t end_decrypt)
{
    se_nv_state_t st;
    lt_ret_t ret;

    ret = se_nv_load(&st);
    if (ret != LT_OK) {
        return ret;
    }
    if (((st.flags & SE_NV_FLAG_FILL) == 0U) || ((st.flags & SE_NV_FLAG_OTP) == 0U)) {
        return LT_FAIL;
    }
    if ((end_encrypt < st.base_encrypt) || (end_decrypt < st.base_decrypt)) {
        return LT_PARAM_ERR;
    }
    return log_append_ends(end_encrypt, end_decrypt);
}

lt_ret_t se_nv_set_time_floor(uint32_t unix_utc)
{
    se_nv_state_t st;
    lt_ret_t ret;

    ret = se_nv_load(&st);
    if (ret != LT_OK) {
        return ret;
    }
    if (unix_utc <= st.time_floor) {
        return LT_OK;
    }
    st.time_floor = unix_utc;
    st.flags |= SE_NV_FLAG_TIME;
    return jrn_append_or_fold(&st, SE_NV_JRN_TIME, unix_utc, 1);
}

lt_ret_t se_nv_get_time_floor(uint32_t *unix_utc, int *present)
{
    se_nv_state_t st;
    lt_ret_t ret;

    if ((unix_utc == NULL) || (present == NULL)) {
        return LT_PARAM_ERR;
    }
    *present = 0;
    *unix_utc = 0U;
    ret = se_nv_load(&st);
    if (ret != LT_OK) {
        return ret;
    }
    if ((st.flags & SE_NV_FLAG_TIME) == 0U) {
        return LT_OK;
    }
    *present = 1;
    *unix_utc = st.time_floor;
    return LT_OK;
}

lt_ret_t se_nv_set_pairing(uint8_t slot, const uint8_t priv[SE_NV_PAIRING_KEY_LEN],
                           const uint8_t pub[SE_NV_PAIRING_KEY_LEN])
{
    se_nv_state_t st;
    lt_ret_t ret;

    if ((priv == NULL) || (pub == NULL) || (slot < (uint8_t)TR01_PAIRING_KEY_SLOT_INDEX_1) ||
        (slot > (uint8_t)TR01_PAIRING_KEY_SLOT_INDEX_3)) {
        return LT_PARAM_ERR;
    }
    ret = se_nv_load(&st);
    if (ret != LT_OK) {
        return ret;
    }
    st.pairing_slot = slot;
    (void)memcpy(st.pairing_pub, pub, SE_NV_PAIRING_KEY_LEN);
    st.flags |= SE_NV_FLAG_PAIRING;
    {
        nv_pairing_ctx_t ctx = { &st, priv };

        return nv_mutate(nv_pack_pairing_cb, &ctx);
    }
}

lt_ret_t se_nv_get_pairing(uint8_t *slot, uint8_t priv[SE_NV_PAIRING_KEY_LEN],
                           uint8_t pub[SE_NV_PAIRING_KEY_LEN])
{
    uint32_t flags = 0U;
    uint8_t sl = 0U;
    int present = 0;
    lt_ret_t ret;

    if ((slot == NULL) || (priv == NULL) || (pub == NULL)) {
        return LT_PARAM_ERR;
    }
    ret = nv_rec_present(&present);
    if (ret != LT_OK) {
        return ret;
    }
    if (present == 0) {
        return LT_FAIL;
    }
    ret = nv_read_u32(SE_NV_OFF_FLAGS, &flags);
    if (ret != LT_OK) {
        return ret;
    }
    if ((flags & SE_NV_FLAG_PAIRING) == 0U) {
        return LT_FAIL;
    }
    ret = se_tropic_port_nv_slice_read(SE_NV_OFF_P_SLOT, &sl, 1U);
    if (ret != LT_OK) {
        return ret;
    }
    if ((sl < (uint8_t)TR01_PAIRING_KEY_SLOT_INDEX_1) ||
        (sl > (uint8_t)TR01_PAIRING_KEY_SLOT_INDEX_3)) {
        return SE_TROPIC_LT_TAMPERED;
    }
    ret = se_tropic_port_nv_slice_read(SE_NV_OFF_P_PUB, pub, SE_NV_PAIRING_KEY_LEN);
    if (ret != LT_OK) {
        return ret;
    }
    ret = se_tropic_port_nv_slice_read(SE_NV_OFF_P_PRIV, priv, SE_NV_PAIRING_KEY_LEN);
    if (ret != LT_OK) {
        wc_ForceZero(pub, SE_NV_PAIRING_KEY_LEN);
        return ret;
    }
    *slot = sl;
    return LT_OK;
}

lt_ret_t se_nv_clear_pairing(void)
{
    se_nv_state_t st;
    lt_ret_t ret;

    ret = se_nv_load(&st);
    if (ret != LT_OK) {
        return ret;
    }
    st.flags &= (uint32_t)~SE_NV_FLAG_PAIRING;
    st.pairing_slot = 0U;
    (void)memset(st.pairing_pub, 0, sizeof(st.pairing_pub));
    {
        nv_pairing_ctx_t ctx = { &st, NULL };

        return nv_mutate(nv_pack_pairing_cb, &ctx);
    }
}

void se_nv_pending_fill_set(const uint8_t fill_id[SE_NV_FILL_ID_LEN])
{
    if (fill_id == NULL) {
        return;
    }
    (void)memcpy(s_pending_fill, fill_id, SE_NV_FILL_ID_LEN);
    s_pending_valid = 1U;
}

int se_nv_pending_fill_take(uint8_t fill_id[SE_NV_FILL_ID_LEN])
{
    if ((fill_id == NULL) || (s_pending_valid == 0U)) {
        return 0;
    }
    (void)memcpy(fill_id, s_pending_fill, SE_NV_FILL_ID_LEN);
    se_nv_pending_fill_clear();
    return 1;
}

void se_nv_pending_fill_clear(void)
{
    wc_ForceZero(s_pending_fill, sizeof(s_pending_fill));
    s_pending_valid = 0U;
}

int se_nv_has_owner(void)
{
    return nv_has_u16(SE_NV_OFF_OWNER_LEN, 1U, SE_NV_OWNER_SPKI_MAX);
}

int se_nv_has_device_seed(void)
{
    return nv_has_u16(SE_NV_OFF_SK_LEN, SE_NV_DEVICE_SEED_LEN, SE_NV_DEVICE_SEED_LEN);
}

int se_nv_has_mlkem(void)
{
    return nv_has_u16(SE_NV_OFF_MLKEM_LEN, SE_NV_MLKEM_MAX, SE_NV_MLKEM_MAX);
}

lt_ret_t se_nv_get_owner_spki(uint8_t *out, uint16_t *len)
{
    uint16_t n = 0U;
    int present = 0;
    lt_ret_t ret;

    if ((out == NULL) || (len == NULL)) {
        return LT_PARAM_ERR;
    }
    *len = 0U;
    ret = nv_rec_present(&present);
    if (ret != LT_OK) {
        return ret;
    }
    if (present == 0) {
        return LT_FAIL;
    }
    ret = nv_read_u16(SE_NV_OFF_OWNER_LEN, &n);
    if (ret != LT_OK) {
        return ret;
    }
    if ((n == 0U) || (n > SE_NV_OWNER_SPKI_MAX)) {
        return (n > SE_NV_OWNER_SPKI_MAX) ? SE_TROPIC_LT_TAMPERED : LT_FAIL;
    }
    ret = se_tropic_port_nv_slice_read(SE_NV_OFF_OWNER, out, n);
    if (ret != LT_OK) {
        return ret;
    }
    *len = n;
    return LT_OK;
}

lt_ret_t se_nv_set_owner(const uint8_t *spki, uint16_t spki_len,
                         const uint8_t pw_hash[SE_NV_PW_HASH_LEN])
{
    nv_owner_ctx_t ctx;

    if ((spki == NULL) || (pw_hash == NULL) || (spki_len == 0U) ||
        (spki_len > SE_NV_OWNER_SPKI_MAX)) {
        return LT_PARAM_ERR;
    }
    ctx.spki = spki;
    ctx.spki_len = spki_len;
    ctx.pw_hash = pw_hash;
    return nv_mutate(nv_set_owner_cb, &ctx);
}

lt_ret_t se_nv_get_pw_hash(uint8_t out[SE_NV_PW_HASH_LEN])
{
    uint16_t n = 0U;
    int present = 0;
    lt_ret_t ret;

    if (out == NULL) {
        return LT_PARAM_ERR;
    }
    ret = nv_rec_present(&present);
    if (ret != LT_OK) {
        return ret;
    }
    if (present == 0) {
        return LT_FAIL;
    }
    ret = nv_read_u16(SE_NV_OFF_OWNER_LEN, &n);
    if (ret != LT_OK) {
        return ret;
    }
    if (n == 0U) {
        return LT_FAIL;
    }
    return se_tropic_port_nv_slice_read(SE_NV_OFF_PW, out, SE_NV_PW_HASH_LEN);
}

lt_ret_t se_nv_get_device_seed(uint8_t *out, uint16_t *len, uint16_t cap)
{
    uint16_t n = 0U;
    int present = 0;
    lt_ret_t ret;

    if ((out == NULL) || (len == NULL)) {
        return LT_PARAM_ERR;
    }
    *len = 0U;
    ret = nv_rec_present(&present);
    if (ret != LT_OK) {
        return ret;
    }
    if (present == 0) {
        return LT_FAIL;
    }
    ret = nv_read_u16(SE_NV_OFF_SK_LEN, &n);
    if (ret != LT_OK) {
        return ret;
    }
    if (n != SE_NV_DEVICE_SEED_LEN) {
        return (n == 0U) ? LT_FAIL : SE_TROPIC_LT_TAMPERED;
    }
    if (cap < n) {
        return LT_PARAM_ERR;
    }
    ret = se_tropic_port_nv_slice_read(SE_NV_OFF_SK, out, n);
    if (ret != LT_OK) {
        return ret;
    }
    *len = n;
    return LT_OK;
}

lt_ret_t se_nv_set_device_seed(const uint8_t *seed, uint16_t len)
{
    nv_blob_ctx_t ctx;

    if ((seed == NULL) || len != SE_NV_DEVICE_SEED_LEN) {
        return LT_PARAM_ERR;
    }
    ctx.der = seed;
    ctx.len = len;
    return nv_mutate(nv_set_sk_cb, &ctx);
}

lt_ret_t se_nv_get_mlkem_pk(uint8_t *out, uint16_t *len)
{
    uint16_t n = 0U;
    int present = 0;
    lt_ret_t ret;

    if ((out == NULL) || (len == NULL)) {
        return LT_PARAM_ERR;
    }
    *len = 0U;
    ret = nv_rec_present(&present);
    if (ret != LT_OK) {
        return ret;
    }
    if (present == 0) {
        return LT_FAIL;
    }
    ret = nv_read_u16(SE_NV_OFF_MLKEM_LEN, &n);
    if (ret != LT_OK) {
        return ret;
    }
    if ((n == 0U) || (n > SE_NV_MLKEM_MAX)) {
        return (n > SE_NV_MLKEM_MAX) ? SE_TROPIC_LT_TAMPERED : LT_FAIL;
    }
    ret = se_tropic_port_nv_slice_read(SE_NV_OFF_MLKEM, out, n);
    if (ret != LT_OK) {
        return ret;
    }
    *len = n;
    return LT_OK;
}

lt_ret_t se_nv_set_mlkem_pk(const uint8_t *pk, uint16_t len)
{
    nv_blob_ctx_t ctx;

    if ((pk == NULL) || (len != SE_NV_MLKEM_MAX)) {
        return LT_PARAM_ERR;
    }
    ctx.der = pk;
    ctx.len = len;
    return nv_mutate(nv_set_mlkem_cb, &ctx);
}

lt_ret_t se_nv_clear_except_pairing(void)
{
    return nv_mutate(nv_clear_except_pairing_cb, NULL);
}
