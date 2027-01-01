#include <string.h>
#include <pthread.h>

#include "sta.h"
#include "peer.h"

/*
 * Station MAC-learning table.
 *
 * Maps a wireless-station MAC to the WTP peer whose uplink traffic carried it,
 * so the AC can steer known-unicast downlink frames to the right WTP. Guarded
 * by the shared g_peers_lock (declared in peer.h), same as the peer table.
 */

station_ctx_t g_stations[MAX_STATION_ENTRIES];

/* Learn/refresh that `peer` owns a station with source MAC `src_mac`. */
void station_learn(wtp_peer_t *peer, const uint8_t src_mac[6])
{
    pthread_mutex_lock(&g_peers_lock);
    for (size_t i = 0; i < MAX_STATION_ENTRIES; i++) {
        station_ctx_t *s = &g_stations[i];
        if (s->in_use && memcmp(s->mac, src_mac, 6) == 0) {
            s->peer = peer;                  /* moved or reconnected */
            pthread_mutex_unlock(&g_peers_lock);
            return;
        }
        if (!s->in_use) {                     /* first free slot */
            memcpy(s->mac, src_mac, 6);
            s->peer = peer;
            s->in_use = true;
            pthread_mutex_unlock(&g_peers_lock);
            return;
        }
    }
    /* Table full: drop the learning update (never steal from a live entry). */
    pthread_mutex_unlock(&g_peers_lock);
}

/* Unlocked station lookup (caller must hold g_peers_lock). */
wtp_peer_t *station_lookup_locked(const uint8_t dst_mac[6])
{
    for (size_t i = 0; i < MAX_STATION_ENTRIES; i++) {
        station_ctx_t *s = &g_stations[i];
        if (s->in_use && memcmp(s->mac, dst_mac, 6) == 0) {
            return s->peer;
        }
    }
    return NULL;
}

/* Remove all learned station entries pointing to `peer` (caller holds g_peers_lock). */
void station_flush_peer_locked(const wtp_peer_t *peer)
{
    if (!peer)
        return;
    for (size_t i = 0; i < MAX_STATION_ENTRIES; i++) {
        if (g_stations[i].in_use && g_stations[i].peer == peer) {
            memset(&g_stations[i], 0, sizeof(g_stations[i]));
        }
    }
}