/**
 * @file    host_usb_debug_stub.c
 * @brief   stdout stand-in for se_usb_debug_puts (A–M tests and brick_lab; not se_host)
 */
#include "se_usb_tls.h"
#include <stdio.h>

int se_usb_debug_puts(const char *msg)
{
    if (msg == NULL) {
        return -1;
    }
    (void)fputs(msg, stdout);
    (void)fputc('\n', stdout);
    (void)fflush(stdout);
    return 0;
}

int se_usb_tls_rx_take(uint8_t *out, uint32_t max)
{
    (void)out;
    (void)max;
    return 0;
}

void se_usb_tls_clear_rx(void)
{
}
