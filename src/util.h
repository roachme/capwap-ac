#ifndef CW_AC_UTIL_H
#define CW_AC_UTIL_H

#include <stdint.h>

/* Monotonic clock in milliseconds (RFC 5415 timers need a wall independent of
 * clock adjustments). */
int64_t now_ms(void);

/* Number of WTPs currently in RUN (or beyond) state. */
int connected_wtps(void);

#endif