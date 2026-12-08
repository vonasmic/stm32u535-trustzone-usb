/**
 * @file    test_time_floor.c
 * @brief   NV time floor is written only after a committed TLS handshake
 *
 * Stubs se_nv_set_time_floor / se_nv_get_time_floor and HAL_GetTick.
 * Models SECURE_TlsStart: clear (reset), se_time_set_unix, se_time_arm_begin.
 */
#include "se_nv.h"
#include "se_time.h"

#include <stdio.h>

#define FLOOR_A 1710000000u
#define FLOOR_B 1800000000u
#define FLOOR_FAR 2145916800u

static uint32_t g_tick;
static uint32_t g_floor;
static int g_present;
static int g_set_calls;
static int g_refused;
static uint32_t g_last_set;

uint32_t HAL_GetTick(void)
{
    return g_tick;
}

lt_ret_t se_nv_get_time_floor(uint32_t *unix_utc, int *present)
{
    if ((unix_utc == NULL) || (present == NULL)) {
        return LT_PARAM_ERR;
    }
    *unix_utc = g_floor;
    *present = g_present;
    return LT_OK;
}

lt_ret_t se_nv_set_time_floor(uint32_t unix_utc, int fold)
{
    (void)fold;
    g_set_calls++;
    g_last_set = unix_utc;
    if ((g_present != 0) && (unix_utc <= g_floor)) {
        g_refused++;
        return LT_FAIL;
    }
    g_floor = unix_utc;
    g_present = 1;
    return LT_OK;
}

static int g_fail;

static void expect_eq(unsigned long got, unsigned long want, const char *msg)
{
    if (got != want) {
        fprintf(stderr, "FAIL %s (got %lu expected %lu)\n", msg, got, want);
        g_fail = 1;
    }
}

/** TlsStart prefix: previous session ends, then the host time is applied. */
static int tls_start_time(uint32_t unix_utc)
{
    se_time_clear_synced();
    return se_time_set_unix(unix_utc);
}

int main(void)
{
    int rc;
    int sets;

    g_tick = 10000U;
    g_floor = FLOOR_A;
    g_present = 1;
    g_set_calls = 0;
    g_refused = 0;

    se_time_boot_restore();
    expect_eq((unsigned long)se_time_is_synced(), 0UL, "boot leaves the clock unsynced");
    expect_eq((unsigned long)g_set_calls, 0UL, "boot restore does not write NV");

    /* Host time updates RAM only. Far-future value must not touch NV. */
    sets = g_set_calls;
    rc = tls_start_time(FLOOR_FAR);
    se_time_arm_begin();
    expect_eq((unsigned long)rc, 0UL, "future host time is accepted in RAM");
    expect_eq((unsigned long)se_time_unix_now(), (unsigned long)FLOOR_FAR, "RAM clock is the host time");
    expect_eq((unsigned long)g_set_calls, (unsigned long)sets, "set_unix does not write NV");
    expect_eq((unsigned long)g_floor, (unsigned long)FLOOR_A, "NV floor unchanged before handshake");

    /* Handshake never finishes: abort restores RAM and does not write. */
    se_time_clear_synced();
    expect_eq((unsigned long)g_set_calls, (unsigned long)sets, "abort does not write NV");
    expect_eq((unsigned long)g_floor, (unsigned long)FLOOR_A, "abort leaves the stored floor");
    expect_eq((unsigned long)se_time_is_synced(), 0UL, "abort clears sync");
    rc = se_time_set_unix(FLOOR_A);
    expect_eq((unsigned long)rc, 0UL, "RAM floor rolled back to NV, not the future host time");
    expect_eq((unsigned long)g_set_calls, (unsigned long)sets, "rollback check does not write NV");
    se_time_clear_synced();

    /* Stale host: synced, RAM and NV stay on the floor. */
    rc = tls_start_time(FLOOR_B);
    se_time_arm_begin();
    expect_eq((unsigned long)rc, 0UL, "newer host time updates RAM");
    sets = g_set_calls;
    rc = se_time_set_unix(FLOOR_A);
    expect_eq((unsigned long)rc, 1UL, "stale host keeps the floor");
    expect_eq((unsigned long)se_time_unix_now(), (unsigned long)FLOOR_B, "stale host does not lower RAM");
    expect_eq((unsigned long)g_set_calls, (unsigned long)sets, "stale host does not write NV");
    expect_eq((unsigned long)g_floor, (unsigned long)FLOOR_A, "stale host leaves NV");
    se_time_clear_synced();
    expect_eq((unsigned long)g_floor, (unsigned long)FLOOR_A, "uncommitted newer RAM time is dropped");

    /* Successful handshake commits, and only a strictly higher session clock. */
    rc = tls_start_time(FLOOR_B);
    se_time_arm_begin();
    expect_eq((unsigned long)rc, 0UL, "session time armed");
    sets = g_set_calls;
    se_time_handshake_commit(1);
    expect_eq((unsigned long)g_set_calls, (unsigned long)(sets + 1), "commit writes NV once");
    expect_eq((unsigned long)g_last_set, (unsigned long)FLOOR_B, "commit stores the session time");
    expect_eq((unsigned long)g_floor, (unsigned long)FLOOR_B, "NV floor rose after handshake");

    g_tick += 2500U;
    se_time_clear_synced();
    expect_eq((unsigned long)g_set_calls, (unsigned long)(sets + 2), "clear writes ticks since handshake");
    expect_eq((unsigned long)g_floor, (unsigned long)(FLOOR_B + 2U), "NV floor includes the session tick");

    /* A later host time without a new commit must not move the floor. */
    sets = g_set_calls;
    rc = tls_start_time(FLOOR_FAR);
    se_time_arm_begin();
    expect_eq((unsigned long)rc, 0UL, "later host time still accepted in RAM");
    se_time_clear_synced();
    expect_eq((unsigned long)g_set_calls, (unsigned long)sets, "second abort does not write NV");
    expect_eq((unsigned long)g_floor, (unsigned long)(FLOOR_B + 2U), "floor stays at the committed value");

    /* Equal to the stored floor: handshake commits the flag but does not write. */
    rc = tls_start_time(FLOOR_B + 2U);
    se_time_arm_begin();
    expect_eq((unsigned long)rc, 0UL, "time equal to the floor updates RAM");
    sets = g_set_calls;
    se_time_handshake_commit(1);
    expect_eq((unsigned long)g_set_calls, (unsigned long)sets, "equal session time does not write NV");
    g_tick += 1000U;
    se_time_clear_synced();
    expect_eq((unsigned long)g_floor, (unsigned long)(FLOOR_B + 3U), "tick after an equal commit is stored");

    /* No stored floor yet: set_unix still does not write; commit does. */
    g_present = 0;
    g_floor = 0U;
    se_time_clear_synced();
    sets = g_set_calls;
    rc = tls_start_time(FLOOR_A);
    se_time_arm_begin();
    expect_eq((unsigned long)rc, 0UL, "first host time is accepted");
    expect_eq((unsigned long)g_set_calls, (unsigned long)sets, "first set_unix does not write NV");
    expect_eq((unsigned long)g_present, 0UL, "NV still has no floor before handshake");
    se_time_handshake_commit(1);
    expect_eq((unsigned long)g_present, 1UL, "first commit creates the floor");
    expect_eq((unsigned long)g_floor, (unsigned long)FLOOR_A, "first floor is the session time");

    rc = se_time_set_unix(0U);
    expect_eq((unsigned long)rc, (unsigned long)-1, "zero unix is rejected");
    expect_eq((unsigned long)g_floor, (unsigned long)FLOOR_A, "rejected unix does not write NV");

    expect_eq((unsigned long)g_refused, 0UL, "NV was never asked to lower the floor");

    if (g_fail != 0) {
        return 1;
    }
    printf("ok\n");
    return 0;
}
