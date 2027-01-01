/**
 * @file util.h
 * @brief Small shared helpers for the AC daemon.
 *
 * Generic utilities used across the control plane and peer/station modules:
 * a monotonic millisecond clock and a count of currently-connected WTPs. Kept
 * apart from the peer and station tables so those modules own only their own
 * data.
 */
#ifndef CW_AC_UTIL_H
#define CW_AC_UTIL_H

#include <stdint.h>

/**
 * @brief Current monotonic time in milliseconds.
 * @return milliseconds since an arbitrary, boot-relative origin.
 *
 * Monotonic time is unaffected by wall-clock adjustments, which RFC 5415 timers
 * rely on.
 */
int64_t now_ms(void);

/**
 * @brief Number of WTPs currently in RUN (or later) state.
 * @return count of connected, running WTPs.
 *
 * Drives the load the AC advertises in Discovery Responses.
 */
int connected_wtps(void);

#endif