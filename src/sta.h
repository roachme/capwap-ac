/**
 * @file sta.h
 * @brief Station MAC-learning table for the AC.
 *
 * The AC learns which wireless-station MAC lives behind which WTP from the
 * source addresses of uplink frames. This header declares the station table,
 * its entry type, and the operations used to learn, resolve, and flush station
 * bindings for data-plane downlink steering. The WTP peer-session table lives
 * in @c peer.h.
 */
#ifndef CW_AC_STA_H
#define CW_AC_STA_H

#include <stdint.h>
#include <stdbool.h>

#include "peer.h"   /* wtp_peer_t, shared g_peers_lock */

/** Maximum number of learned station MACs the AC tracks at once. */
#define MAX_STATION_ENTRIES 4096

/**
 * @brief A learned station binding.
 *
 * Maps one wireless-station MAC to the @ref wtp_peer_t whose uplink traffic
 * carried it. Used for known-unicast downlink steering. Entries live in
 * @ref g_stations and are guarded by the shared @ref g_peers_lock.
 */
typedef struct station_context {
    bool     in_use;      /**< slot holds a live binding */
    uint8_t  mac[6];      /**< the station's Ethernet MAC */
    wtp_peer_t *peer;     /**< WTP that owns this station (NULL = wired side) */
} station_ctx_t;

/** The learned-station table. */
extern station_ctx_t g_stations[MAX_STATION_ENTRIES];

/**
 * @brief Learn or refresh the WTP that owns a station MAC.
 * @param peer    the WTP behind which the station was seen (NULL marks a
 *                wired-side station).
 * @param src_mac the station's source MAC (6 bytes).
 *
 * Locks @ref g_peers_lock internally. If the MAC is already known its binding is
 * refreshed (the station moved or reconnected); otherwise the first free slot is
 * used. When the table is full the update is dropped rather than evicting a live
 * entry.
 */
void station_learn(wtp_peer_t *peer, const uint8_t src_mac[6]);

/**
 * @brief Resolve the WTP that owns a destination MAC.
 * @param dst_mac the destination MAC (6 bytes).
 * @return the owning @ref wtp_peer_t, or NULL if unknown (caller floods).
 *
 * Caller must hold @ref g_peers_lock.
 */
wtp_peer_t *station_lookup_locked(const uint8_t dst_mac[6]);

/**
 * @brief Remove every learned binding that points to a given peer.
 * @param peer the peer whose station entries to drop (or NULL for no-op).
 *
 * Called when a WTP dies or is reaped so stale MAC->WTP pointers are not left
 * behind. Caller must hold @ref g_peers_lock.
 */
void station_flush_peer_locked(const wtp_peer_t *peer);

#endif