/**
 * @file util.c
 * @brief Small shared helpers for the AC daemon.
 *
 * Monotonic time and the connected-WTP count, used across the control plane
 * and the peer/station modules.
 */
#include <time.h>
#include <stdint.h>
#include <pthread.h>

#include "util.h"
#include "peer.h"

/* Monotonic clock in milliseconds (RFC 5415 timers need a wall independent of
 * clock adjustments). */
int64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

int connected_wtps(void)
{
    int n = 0;
    pthread_mutex_lock(&g_peers_lock);
    for (size_t i = 0; i < MAX_WTP_PEERS; i++)
        if (g_peers[i].in_use && g_peers[i].state >= CW_STATE_RUN)
            n++;
    pthread_mutex_unlock(&g_peers_lock);
    return n;
}