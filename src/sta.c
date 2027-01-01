/**
 * @file sta.c
 * @brief Station MAC-learning table for the AC (data plane).
 *
 * Learns which wireless-station MAC is behind which WTP, and serves that
 * binding to the data-path so downlink frames can be steered to the right WTP.
 * The table is guarded by the shared @ref g_peers_lock (declared in @c peer.h),
 * the same lock that guards the peer table.
 */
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

/**
 * @brief Learn or refresh the WTP that owns a station MAC.
 * @param peer    the WTP behind which the station was seen (NULL = wired side).
 * @param src_mac the station's source MAC (6 bytes).
 *
 * If the MAC is already known its binding is updated (the station moved or
 * reconnected); otherwise it is placed in the first free slot. When the table is
 * full the update is dropped rather than evicting a live entry.
 */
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

/**
 * @brief Resolve the WTP owning a destination MAC.
 * @param dst_mac the destination MAC (6 bytes).
 * @return the owning @ref wtp_peer_t, or NULL if unknown (caller floods).
 * @pre caller holds @ref g_peers_lock.
 */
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

/**
 * @brief Remove every learned binding that points to a given peer.
 * @param peer the peer whose station entries to drop (NULL for no-op).
 * @pre caller holds @ref g_peers_lock.
 */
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