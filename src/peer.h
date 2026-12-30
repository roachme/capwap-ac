#ifndef CW_AC_PEER_H
#define CW_AC_PEER_H

#include <pthread.h>
#include <arpa/inet.h>

#include "../libcapwap/include/capwap/capwap.h"


/* Learned station location: maps a wireless-station MAC to the WTP peer whose
 * uplink traffic carried it. Used for known-unicast downlink steering. Guarded
 * by g_peers_lock, like the peer table. */
#define MAX_STATION_ENTRIES 4096

/* Per-WTP session tracked by the AC, keyed by control-plane peer address.
 * The peer-table capacity must match the AC's advertised max-WTP capacity so
 * the two never drift. */
#define MAX_WTP_PEERS CW_AC_MAX_WTPS

/* Reassembly buffer for control messages that span multiple fragments must be
 * larger than a single MTU-frame fragment (CW_PACKET_SIZE); RFC 5415 §3.4 warns to
 * size buffers for the expected message throughput. */
#define FRAG_REASM_SIZE         4096
#define FRAG_REASM_TIMEOUT_MS   15000   /* discard a partial set after 15s */
/* Number of 8-octet blocks in the reassembly buffer (fragment offsets are in
 * 8-octet units, and overlapping fragments are not allowed). */
#define FRAG_MAX_BLOCKS         (FRAG_REASM_SIZE / 8)
#define FRAG_BITMAP_BYTES       ((FRAG_MAX_BLOCKS + 7) / 8)

typedef struct frag_reasm {
    bool      active;             /* a fragment set is being accumulated     */
    uint16_t  frag_id;            /* Fragment ID of the set being assembled  */
    uint8_t   buf[FRAG_REASM_SIZE]; /* reassembled payload (post-transport-header) */
    size_t    span;               /* highest end byte offset received         */
    uint8_t   have[FRAG_BITMAP_BYTES]; /* received 8-octet block bitmap      */
    bool      got_last;           /* last fragment (L bit) received          */
    uint32_t  last_ms;            /* monotonic time of the newest fragment   */
    /* Copy of the first fragment's CAPWAP Transport Header, so the reassembled
     * payload can be turned back into a complete datagram for processing. */
    uint8_t   first_hdr[CW_HDR_LEN];
    size_t    first_hdr_len;
} frag_reasm_t;

/*
 * @brief Connected WTP object
 *
 * @details In-memory session object representing a single connected WTP and
 * its active CAPWAP connection state.
 */
typedef struct wtp_peer {
    bool              in_use;
    struct sockaddr_storage addr;   /* control-plane peer (IP + source port) */
    socklen_t         addr_len;
    struct sockaddr_storage data_addr; /* data-plane peer (IP + source port) */
    socklen_t         data_len;
    uint8_t           session_id[CW_SESSION_ID_LEN];
    char              wtp_name[CW_MAX_STR_LEN];
    capwap_state_t    state;
    /* Radio bookkeeping (RFC 5415 §3.4 RID). Learned from the Join Request's
     * IEEE 802.11 WTP Radio Information elements, so radio-specific control
     * messages can be validated against the radios this WTP actually owns. */
    uint8_t                 radio_count;                 /* radios advertised in Join */
    uint8_t                 radio_max;                   /* WTP descriptor Max Radios */
    uint8_t                 radio_in_use;                /* WTP descriptor Radios in use */
    cw_80211_radio_info_t   radios[CW_MAX_RADIOS];
    uint8_t           seq_num;      /* last request seq from the WTP */
    bool              data_bound;   /* data keep-alive exchange completed */
    /* Per-WTP data-plane counters (RFC 5415 §4.8.x stats). Updated only by the
     * data-plane thread (single writer). */
    uint64_t          data_frames_rx, data_bytes_rx;   /* WTP -> AC (uplink) */
    uint64_t          data_frames_tx, data_bytes_tx;   /* AC -> WTP (downlink) */
    uint64_t          data_frames_dropped;             /* rejected (unbound/etc.) */
    bool              cs_pending;   /* Change State exchange in progress */
    int64_t           cs_deadline_ms; /* monotonic time the pending exchange must finish */
    int64_t           last_rx_ms;   /* monotonic time we last heard from this WTP */
    /* Last Response cache (RFC 5415 §4.5.3): resend without reprocessing on a
     * duplicate sequence, so a lost Response is recovered across wraparound. */
    uint8_t           resp_cache[CW_PACKET_SIZE];
    uint16_t          resp_cache_len;
    /* Control-channel retransmission (RFC 5415 §4.8.1/§4.8.3): while a Response
     * awaits the WTP's next step in the exchange, retransmit it every
     * RetransmitInterval up to MaxRetransmissions, then tear the session down.
     * rtx_armed is cleared when the WTP advances to a new request. */
    bool              rtx_armed;
    uint8_t           rtx_count;
    int64_t           rtx_deadline_ms;
    /* Fragmented control-message reassembly state (RFC 5415 §3.4/§4.3). */
    frag_reasm_t      frag;
} wtp_peer_t;

typedef struct station_context {
    bool     in_use;
    uint8_t  mac[6];
    wtp_peer_t *peer;
} station_ctx_t;

extern wtp_peer_t g_peers[MAX_WTP_PEERS];
extern pthread_mutex_t g_peers_lock;
extern station_ctx_t g_stations[MAX_STATION_ENTRIES];


wtp_peer_t *find_peer_or_create(const struct sockaddr_storage *addr, socklen_t addr_len);
int peer_addr_cmp(const struct sockaddr_storage *a, const struct sockaddr_storage *b);
void peer_touch(const struct sockaddr_storage *addr);
void peer_addr_str(const struct sockaddr_storage *sa, char *out, size_t outlen);
wtp_peer_t *find_peer(const struct sockaddr_storage *addr);
wtp_peer_t *find_peer_by_data_addr(const struct sockaddr_storage *addr);
wtp_peer_t *find_peer_or_create(const struct sockaddr_storage *addr, socklen_t addr_len);
int reap_idle_peers(void);
int64_t now_ms(void);
int connected_wtps(void);
int reap_expired_change_state(void);
void expire_stale_fragments(void);
void station_flush_peer_locked(const wtp_peer_t *peer);
int retransmit_stale_responses(int sock);


void station_learn(wtp_peer_t *peer, const uint8_t src_mac[6]);
wtp_peer_t *station_lookup_locked(const uint8_t dst_mac[6]);

#endif
