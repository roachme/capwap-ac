/**
 * @file peer.h
 * @brief WTP peer-session table for the AC.
 *
 * The AC keeps one @ref wtp_peer_t per connected WTP. This header declares the
 * peer table itself, the @ref wtp_peer_t object, and every operation the
 * control plane performs on its connected WTPs: discovery/join bookkeeping,
 * liveness reaping, ChangeState enforcement, fragment-set expiry, and control
 * retransmission. The station-learning table lives in @c sta.h.
 */
#ifndef CW_AC_PEER_H
#define CW_AC_PEER_H

#include <pthread.h>
#include <arpa/inet.h>

#include "../capwap-lib/include/capwap/capwap.h"

/** Number of simultaneous WTP sessions the AC can track.
 *  Kept equal to the AC's advertised max-WTP capacity (@ref CW_AC_MAX_WTPS) so
 *  the table and the value we advertise never drift apart. */
#define MAX_WTP_PEERS CW_AC_MAX_WTPS

/** Size (bytes) of the buffer used to reassemble a fragmented control message.
 *  Must exceed one MTU-sized fragment (@ref CW_PACKET_SIZE); RFC 5415 §3.4 warns
 *  to size buffers for the expected message throughput. */
#define FRAG_REASM_SIZE         4096
/** Seconds after which a partially-received fragment set is discarded. */
#define FRAG_REASM_TIMEOUT_MS   15000
/** Number of 8-octet blocks that fit in the reassembly buffer. Fragment offsets
 *  are in 8-octet units and overlapping fragments are disallowed. */
#define FRAG_MAX_BLOCKS         (FRAG_REASM_SIZE / 8)
/** Bytes of bitmap needed to track @ref FRAG_MAX_BLOCKS received blocks. */
#define FRAG_BITMAP_BYTES       ((FRAG_MAX_BLOCKS + 7) / 8)

/**
 * @brief In-progress reassembly of one fragmented control message.
 *
 * CAPWAP fragments carry an 8-octet-offset bitmap (@p have) instead of lengths;
 * this structure accumulates those blocks until the last fragment (@p got_last)
 * arrives, and remembers the first fragment's transport header so the finished
 * payload can be turned back into a complete datagram for processing.
 */
typedef struct frag_reasm {
    bool      active;                /**< a fragment set is being accumulated */
    uint16_t  frag_id;               /**< Fragment ID of the set being assembled */
    uint8_t   buf[FRAG_REASM_SIZE];  /**< reassembled payload (post-transport-header) */
    size_t    span;                  /**< highest end byte offset received */
    uint8_t   have[FRAG_BITMAP_BYTES]; /**< bitmask of received 8-octet blocks */
    bool      got_last;              /**< the last fragment (L bit) was received */
    uint32_t  last_ms;               /**< monotonic time of the newest fragment */
    uint8_t   first_hdr[CW_HDR_LEN]; /**< copy of first fragment's transport header */
    size_t    first_hdr_len;         /**< length of the stored header copy */
} frag_reasm_t;

/**
 * @brief A connected WTP, as seen by the AC.
 *
 * In-memory session object representing one WTP and its active CAPWAP
 * connection: control and data-plane endpoints, CAPWAP state, learned radio
 * inventory, session timers, the cached last response for reliable delivery,
 * and retransmission/reassembly bookkeeping. Entries live in @ref g_peers and
 * are guarded by @ref g_peers_lock.
 */
typedef struct wtp_peer {
    bool              in_use;              /**< slot is allocated to a live session */
    struct sockaddr_storage ctrl_addr;     /**< control-plane endpoint (IP + src port) */
    socklen_t         ctrl_len;            /**< length of @p addr */
    struct sockaddr_storage data_addr;     /**< data-plane endpoint (IP + src port) */
    socklen_t         data_len;            /**< length of @p data_addr */
    uint8_t           session_id[CW_SESSION_ID_LEN]; /**< CAPWAP session ID */
    char              wtp_name[CW_MAX_STR_LEN];      /**< WTP's self-reported name */
    capwap_state_t    state;               /**< current CAPWAP state (RUN, JOIN, ...) */
    /* --- Radio bookkeeping (RFC 5415 §3.4 RID) ---
     * Learned from the Join Request's IEEE 802.11 WTP Radio Information
     * elements, so radio-scoped control messages can be validated against the
     * radios this WTP actually owns. */
    uint8_t           radio_count;         /**< radios advertised in the Join */
    uint8_t           radio_max;           /**< WTP descriptor Max Radios */
    uint8_t           radio_in_use;        /**< WTP descriptor Radios in use */
    cw_80211_radio_info_t radios[CW_MAX_RADIOS]; /**< per-radio info from Join */
    uint8_t           seq_num;             /**< last request sequence from the WTP */
    bool              data_bound;          /**< data keep-alive exchange completed */
    /* --- Per-WTP data-plane counters (RFC 5415 §4.8.x) ---
     * Updated only by the data-plane thread (single writer). */
    uint64_t          data_frames_rx, data_bytes_rx; /**< WTP -> AC (uplink) */
    uint64_t          data_frames_tx, data_bytes_tx; /**< AC -> WTP (downlink) */
    uint64_t          data_frames_dropped;           /**< rejected (unbound, etc.) */
    bool              cs_pending;          /**< Change State exchange in progress */
    int64_t           cs_deadline_ms;      /**< monotonic time the pending exchange must finish */
    int64_t           last_rx_ms;          /**< monotonic time we last heard from this WTP */
    /* --- Last Response cache (RFC 5415 §4.5.3) ---
     * Resent without reprocessing when the WTP repeats a sequence number, so a
     * lost Response is recovered even across sequence wraparound. */
    uint8_t           resp_cache[CW_PACKET_SIZE]; /**< cached last response bytes */
    uint16_t          resp_cache_len;             /**< length of the cached response */
    /* --- Control retransmission (RFC 5415 §4.8.1/§4.8.3) ---
     * While a Response awaits the WTP's next exchange step, it is retransmitted
     * every RetransmitInterval up to MaxRetransmissions, then torn down.
     * rtx_armed is cleared when the WTP advances to a new request. */
    bool              rtx_armed;           /**< a response is awaiting retransmission */
    uint8_t           rtx_count;           /**< retransmissions performed so far */
    int64_t           rtx_deadline_ms;     /**< monotonic time of the next retransmit */
    frag_reasm_t      frag;                /**< control-message reassembly state */
} wtp_peer_t;

/* TODO: set default values for the rest of fields  */
#define AC_WTP_INIT() (wtp_peer_t) {    \
    .in_use = false,                    \
}

/** The peer table. One @ref wtp_peer_t per connected WTP. */
extern wtp_peer_t g_peers[MAX_WTP_PEERS];
/** Guards @ref g_peers and @ref g_stations (peer and station tables). */
extern pthread_mutex_t g_peers_lock;


/**
 *@brief Get peer from table or create a slot if peer not found in the table
 */
wtp_peer_t *peer_get(const struct sockaddr_storage *addr, socklen_t addr_len);

/**
 * @brief Find an existing peer or allocate an empty slot for one.
 * @param addr     control-plane endpoint to key on.
 * @param addr_len length of @p addr.
 * @return pointer to the (found or newly-created) peer, or NULL if the table is full.
 */
wtp_peer_t *peer_find_or_create(const struct sockaddr_storage *addr, socklen_t addr_len);

/**
 * @brief Look up a peer by its control-plane endpoint.
 * @param addr control-plane endpoint.
 * @return matching @ref wtp_peer_t, or NULL if none is connected.
 */
wtp_peer_t *peer_find(const struct sockaddr_storage *addr);

/**
 * @brief Look up a peer by its data-plane endpoint.
 * @param addr data-plane endpoint.
 * @return matching @ref wtp_peer_t, or NULL if no peer is data-bound to it.
 */
wtp_peer_t *peer_find_by_data_addr(const struct sockaddr_storage *addr);

/**
 * @brief Record liveness for the peer sending from @p addr.
 * @param addr control-plane endpoint of the sender.
 *
 * Any valid control datagram proves the control channel is up, so a silent WTP
 * can eventually be reaped by @ref reap_idle_peers instead of leaking its slot.
 */
void peer_touch(const struct sockaddr_storage *addr);

/**
 * @brief Three-way, family-agnostic comparison of two endpoints.
 * @param a first endpoint.
 * @param b second endpoint.
 * @return <0, 0, or >0 as @p a sorts before, equal to, or after @p b.
 *
 * IPv4-mapped IPv6 addresses (::ffff:a.b.c.d) are treated as equal to their
 * IPv4 form, so a dual-stack socket can match a v4 and a v4-mapped peer as one.
 */
int peer_addr_cmp(const struct sockaddr_storage *a, const struct sockaddr_storage *b);

/**
 * @brief Format an endpoint's IP address into a string.
 * @param sa     endpoint to format.
 * @param out    caller-provided buffer.
 * @param outlen size of @p out.
 */
void peer_addr_str(const struct sockaddr_storage *sa, char *out, size_t outlen);

/**
 * @brief Expire WTP sessions that have been idle past their timeout.
 * @return number of sessions removed.
 *
 * - A RUN WTP must be heard from (it echoes at EchoInterval, ~30s); silence past
 *   IdleTimeout (300s) means the control channel is gone.
 * - A peer still mid-join/config that never finished is reaped after WaitJoin.
 *
 * Peers with an in-flight exchange (rtx_armed or a pending Change State) are
 * left to their own retransmission/reap timers so the two paths don't race.
 */
int reap_idle_peers(void);

/**
 * @brief Expire peers whose Change State exchange ran past its deadline.
 * @return number removed.
 *
 * Enforces ChangeStatePendingTimer (RFC 5415 §4.7.6).
 */
int reap_expired_change_state(void);

/**
 * @brief Discard per-peer fragment sets idle past @ref FRAG_REASM_TIMEOUT_MS.
 *
 * An abandoned/incomplete fragmented exchange is cleared so it cannot stall its
 * peer slot.
 */
void expire_stale_fragments(void);

/**
 * @brief Retransmit cached responses that have gone unanswered.
 * @param sock bound control-plane socket used to resend.
 * @return number of live retransmissions performed.
 *
 * Implements RFC 5415 §4.8.1/§4.8.3: a peer whose cached Response is retained
 * past RetransmitInterval has it resent, up to MaxRetransmissions; a peer that
 * stays silent past that is declared dead and its session torn down.
 */
int retransmit_stale_responses(int sock);

#endif
