/**
 * @file    se_time.h
 * @brief   Wall-clock time for wolfSSL (set via NSC from NonSecure)
 */
#ifndef SE_TIME_H
#define SE_TIME_H

#include <stdint.h>

/** 1 after NonSecure applied a valid Unix time via SECURE_SetUnixTime_nsc_call. */
int se_time_is_synced(void);

/**
 * Clear TLS sync (disconnect, TLS abort, handshake that never finishes).
 * If this handshake did not commit, RAM is restored from the stored NV floor
 * and NV is not written. If it did commit, the session clock is written only
 * when it is strictly above the stored floor (ticks since the handshake).
 * That follow-up runs once; the committed flag is then clear.
 */
void se_time_clear_synced(void);

/**
 * Mark the clock synced from a host Unix UTC seconds value. Out of range is
 * rejected. RAM is updated only when the value is at or ahead of the current
 * floor; a stale host leaves that floor in place and still counts as synced.
 * Does not write the NV floor and does not start TLS.
 * @return 0 if the clock was updated, 1 if the kept floor is used, -1 if
 *         out of range.
 */
int se_time_set_unix(uint32_t unix_utc);

/** Drop the handshake-committed flag. Call at the start of a new TLS arm. */
void se_time_arm_begin(void);

/**
 * After wolfSSL_connect succeeds, before the application session.
 * Writes the NV floor when the session clock is strictly above the stored
 * floor, then marks the handshake committed. @p fold is set for encrypt and
 * decrypt so that write may fold the NV tail.
 */
void se_time_handshake_commit(int fold);

/** Current Unix UTC, or 0 if not synced. */
uint32_t se_time_unix_now(void);

/**
 * Restore TIME floor from MCU NV (call once early in Secure boot).
 * Does not mark TLS synced; host must still send a timestamp on
 * PROVISION / ENCRYPT / DECRYPT.
 */
void se_time_boot_restore(void);

#endif /* SE_TIME_H */
