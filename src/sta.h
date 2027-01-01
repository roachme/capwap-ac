#ifndef CW_AC_STA_H
#define CW_AC_STA_H

#include <stdint.h>
#include <stdbool.h>

#include "peer.h"   /* wtp_peer_t, shared g_peers_lock */

/* Learned station location: maps a wireless-station MAC to the WTP peer whose
 * uplink traffic carried it. Used for known-unicast downlink steering. Guarded
 * by g_peers_lock (shared with the peer table). */
#define MAX_STATION_ENTRIES 4096

typedef struct station_context {
    bool     in_use;
    uint8_t  mac[6];
    wtp_peer_t *peer;
} station_ctx_t;

extern station_ctx_t g_stations[MAX_STATION_ENTRIES];

/* Learn/refresh that `peer` owns a station with source MAC `src_mac`.
 * peer=NULL marks a wired-side station. Takes g_peers_lock internally. */
void station_learn(wtp_peer_t *peer, const uint8_t src_mac[6]);

/* Unlocked station lookup (caller must hold g_peers_lock). */
wtp_peer_t *station_lookup_locked(const uint8_t dst_mac[6]);

/* Remove all learned station entries pointing to `peer` (caller holds g_peers_lock). */
void station_flush_peer_locked(const wtp_peer_t *peer);

#endif