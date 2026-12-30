/**
 * @file    host_libtropic_config.h
 * @brief   Host-model overrides (small PIN budget)
 *
 * Forced in with -include before firmware headers. Do not include from Secure/.
 */
#ifndef HOST_LIBTROPIC_CONFIG_H
#define HOST_LIBTROPIC_CONFIG_H

/* Keep the model's attempt budget small; firmware defaults higher on silicon.
 * 4 tries consume 8 M&D slots (two per try). */
#define SE_TROPIC_PIN_ROUNDS 4u

#endif /* HOST_LIBTROPIC_CONFIG_H */
