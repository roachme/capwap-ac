#include <time.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <stdbool.h>
#include <pthread.h>
#include <poll.h>
#include <errno.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <netinet/in.h>
#include <net/if.h>

#include "peer.h"
#include "sta.h"
#include "util.h"
#include "config.h"
#include "../common/capwap_common.h"
#include "../capwap-lib/src/common.h"
#include "../capwap-lib/include/capwap/capwap.h"

/* How often the control-plane loop wakes to reap expired timers (ms). Must be
 * far below ChangeStatePendingTimer (25s) so expiry is detected promptly. */
#define AC_TIMER_GRANULARITY_MS 1000

/* Outcome of feeding a CAPWAP fragment into per-peer reassembly. */
enum frag_result {
    FRAG_NEED_MORE = 0, /* held; wait for further fragments                */
    FRAG_COMPLETE,      /* set assembled; out holds a complete datagram     */
    FRAG_DROP,          /* malformed/overlapping/oversized; discard         */
};

#define AC_CTX_INIT() (ac_ctx_t){   \
    .nwtp = 0,                      \
    .cli_sock = -1,                 \
    .ctrl_sock = -1,                \
}

typedef struct ac_context {
    size_t nwtp;                    /* Number of connected WTPs */
    int cli_sock;                   /* CLI socket */
    int ctrl_sock;                  /* Control plane socket */
    int data_sock;                  /* Data plane socket */
    char ac_name[CW_MAX_STR_LEN];   /* AC name */
} ac_ctx_t;

/*
static bool is_wtp_supperted_vendor(void)
{
    return true;
}

static bool is_wtp_supperted_board_version(void)
{
    return true;
}

static bool is_wtp_supperted_hardware_model(void)
{
    return true;
}
*/

static int send_ctrl_reply(int sock, const struct sockaddr_storage *peer, socklen_t peer_len,
                           uint32_t msg_type, uint8_t seq_num, uint8_t rid,
                           int (*pack_fn)(cw_buf_t *),
                           wtp_peer_t *pcache)
{
    cw_buf_t tx;
    cw_pkt_t pkt;
    uint8_t out[CW_PACKET_SIZE];

    pkt.cw_hdr = CW_HDR_INIT(rid, CW_WBID_DOT11, 0);
    pkt.ctrl_hdr = CW_CTRL_INIT(msg_type, seq_num);

    cw_buf_init(&tx, out, sizeof(out));

    if (cw_hdr_put(&tx, &pkt.cw_hdr) < 0)
        return -1;

    /* Save cotrol header offset.  */
    size_t ctrl_start = tx.offset;

    if (cw_ctrl_hdr_put(&tx, &pkt.ctrl_hdr) < 0)
        return -1;

    if (pack_fn && pack_fn(&tx) < 0)
        return -1;

    if (cw_ctrl_hdr_patch_len(&tx, ctrl_start) < 0)
        return -1;

    /* Save outgoing traffic (AC -> WTP): every response the AC sends on the
     * control plane is serialised through this one function, so capture the
     * full datagram here (tx.offset is the complete response length). */
    pcap_save_tx(&tx, "ac.pcap");

    /* Cache the serialized Response for this peer so a duplicate Request (same
     * seq) can be answered from cache without reprocessing (RFC 5415 §4.5.3).
     * Also arm control-channel retransmission (§4.8.1): this Response must be
     * answered by the WTP's next step in the exchange, or it is retransmitted
     * up to MaxRetransmissions. */
    if (pcache) {
        pcache->resp_cache_len = (uint16_t)tx.offset;
        memcpy(pcache->resp_cache, tx.data, (size_t)tx.offset);
        pcache->rtx_armed       = true;
        pcache->rtx_count       = 0;
        pcache->rtx_deadline_ms = now_ms() + (int64_t)CW_TIMER_RETRANSMIT_INTERVAL * 1000;
    }

    ssize_t sent = sendto(sock, tx.data, tx.offset, 0,
                          (const struct sockaddr *)peer, peer_len);
    return (sent == (ssize_t)tx.offset) ? 0 : -1;
}

/* Refuse a duplicate or stale Request: if the seq matches the last one we
 * answered for this peer, resend the cached Response and return 1 (handled);
 * if the seq is older (wrap-aware §4.5.3), ignore and return 2; else 0. */
static int handle_cached_duplicate(int sock, wtp_peer_t *p,
                                   const struct sockaddr_storage *peer,
                                   socklen_t peer_len, uint8_t seq)
{
    if (!p)
        return 0;

    if (p->resp_cache_len == 0)
        return 0;

    if (seq == p->seq_num) {
        sendto(sock, p->resp_cache, p->resp_cache_len, 0,
               (const struct sockaddr *)peer, peer_len);
        CW_LOG_I("<- Duplicate Request (seq=%u) -> resent cached Response", seq);
        return 1;
    }

    /* Wrap-aware "older": the incoming seq is neither the cached one nor
     * clockwise-newer within half the space (so it is a stale/older request). */
    uint8_t delta = (uint8_t)(seq - p->seq_num);
    if (delta > 128 && delta != 0) {
        CW_LOG_I("<- Ignoring older Request (seq=%u, last=%u)", seq, p->seq_num);
        return 2;
    }

    /* Not a duplicate: the WTP has advanced to a new request, so it received
     * our previous Response. Disarm control-channel retransmission (§4.8.1). */
    p->rtx_armed = false;
    p->rtx_count = 0;

    return 0;
}

/* Multi-radio RID bookkeeping (RFC 5415 §3.4). A radio-specific control
 * message carries a 5-bit RID (1..31) in its transport header; RID 0 means the
 * message applies to the WTP as a whole (aggregate). Return true if the given
 * RID is acceptable for `p`: either 0, or a radio the WTP advertised in Join. */
static bool rid_is_valid(const wtp_peer_t *p, uint8_t rid)
{
    if (rid == 0)
        return true;
    if (!p)
        return false;
    for (uint8_t i = 0; i < p->radio_count; i++)
        if (p->radios[i].radio_id == rid)
            return true;
    return false;
}

/* Copy the WTP's advertised radio set (from the Join Request, RFC 5415 §3.4 /
 * §4.6.41 + §6.25 radio information) into the peer for RID bookkeeping. */
static void learn_wtp_radios(wtp_peer_t *p, const cw_join_request_t *req)
{
    uint8_t n = req->radio_count;
    if (n > CW_MAX_RADIOS)
        n = CW_MAX_RADIOS;
    p->radio_count   = n;
    p->radio_max     = req->descriptor.max_radios;
    p->radio_in_use  = req->descriptor.radios_in_use;
    for (uint8_t i = 0; i < n; i++)
        p->radios[i] = req->radios[i];
    p->radio_count = n;
}

/* How many radios does the peer know about (for status logging)? */
static int peer_radio_summary(const wtp_peer_t *p, char *out, size_t outlen)
{
    int off = 0;
    for (uint8_t i = 0; i < p->radio_count && outlen > 0; i++) {
        int wrote = snprintf(out + off, outlen - (size_t)off, "%s%u",
                             i ? "," : "", p->radios[i].radio_id);
        if (wrote < 0 || (size_t)wrote >= outlen - (size_t)off)
            break;
        off += wrote;
    }
    if (off == 0 && outlen > 0)
        snprintf(out, outlen, "(none)");
    return off;
}

/* Reassemble one CAPWAP control fragment (RFC 5415 §3.4/§4.3). `in`/`n` is the
 * whole received datagram (transport header already parsed into `hdr`). On
 * FRAG_COMPLETE, `out` is filled with the complete datagram (first transport
 * header + control header + all elements) and *out_len holds its size, ready
 * for the caller to process as a normal control message. */
static enum frag_result process_fragment(wtp_peer_t *p, const cw_hdr_t *hdr,
                                         const uint8_t *in, size_t n,
                                         uint8_t *out, size_t *out_len)
{
    /* Fragment Offset is a 13-bit value in units of 8 octets. */
    size_t off = (size_t)hdr->frag_offset * 8;
    bool   is_last  = (hdr->flags & CW_HDR_FLAG_L) != 0;

    /* The fragment payload is everything after the CAPWAP Transport Header. */
    size_t hlen = (size_t)hdr->hlen * CW_HDR_WORD_SIZE; /* transport header bytes */
    if (n < hlen)
        return FRAG_DROP;
    const uint8_t *payload = in + hlen;
    size_t plen = n - hlen;

    frag_reasm_t *f = &p->frag;

    /* A fresh set: either the first fragment of a new exchange, or a fragment
     * whose Fragment ID differs from the current set. RFC 5415 warns about
     * mis-association, so a new Fragment ID replaces any stale partial set. */
    if (!f->active || f->frag_id != hdr->frag_id) {
        memset(f, 0, sizeof(*f));
        f->active  = true;
        f->frag_id = hdr->frag_id;
    }

    /* Edge case: reject an offset/length that would exceed the buffer, and a
     * zero-length fragment (nothing to place). */
    if (plen == 0 || off > FRAG_REASM_SIZE || plen > FRAG_REASM_SIZE - off) {
        CW_LOG_I("Fragment (frag_id=%u) bad offset/length -> dropped", hdr->frag_id);
        memset(f, 0, sizeof(*f));
        return FRAG_DROP;
    }

    /* Edge case: overlapping fragments are explicitly NOT allowed (§4.3). A
     * fragment may touch the existing span end exactly (contiguous) but must
     * not overlap already-received 8-octet blocks. */
    size_t first_block = off / 8;
    size_t last_block  = (off + plen - 1) / 8;
    for (size_t b = first_block; b <= last_block; b++) {
        if (f->have[b / 8] & (1u << (b % 8))) {
            CW_LOG_I("Overlapping fragment (frag_id=%u, block %zu) -> dropped",
                   hdr->frag_id, b);
            memset(f, 0, sizeof(*f));
            return FRAG_DROP;
        }
    }

    /* Edge case: a fragment that arrives after the Last fragment (L) was
     * received is only valid if it is exactly contiguous at the tail - reject
     * anything else (a duplicated/extra tail before final placement). */
    if (f->got_last && off + plen > f->span) {
        CW_LOG_I("Fragment after Last flag extends beyond final -> dropped");
        memset(f, 0, sizeof(*f));
        return FRAG_DROP;
    }

    /* Copy into place, mark the received 8-octet blocks. */
    memcpy(f->buf + off, payload, plen);
    for (size_t b = first_block; b <= last_block; b++)
        f->have[b / 8] |= (uint8_t)(1u << (b % 8));

    if (off + plen > f->span)
        f->span = off + plen;

    /* Cache the first fragment's transport header (offset 0) if not already. */
    if (off == 0 && f->first_hdr_len == 0) {
        f->first_hdr_len = hlen;
        memcpy(f->first_hdr, in, hlen);
    }

    if (is_last)
        f->got_last = true;
    f->last_ms = (uint32_t)now_ms();

    /* Complete only when we have the first fragment (byte 0), the Last flag,
     * and every 8-octet block up to span is present (no holes). */
    if (f->first_hdr_len > 0 && f->got_last && f->span > 0) {
        size_t nblocks = (f->span + 7) / 8;
        bool   hole = false;
        for (size_t blk = 0; blk < nblocks; blk++) {
            if (!(f->have[blk / 8] & (1u << (blk % 8)))) {
                hole = true;
                break;
            }
        }
        if (!hole) {
            if (f->first_hdr_len + f->span > FRAG_REASM_SIZE) {
                memset(f, 0, sizeof(*f));
                return FRAG_DROP;
            }
            /* The reassembled message is no longer a fragment, so clear the F
             * (and L) bits on the copied first header before processing. In the
             * wire header those live in byte 3 (b3) at bits 7 (F) and 6 (L). */
            memcpy(out, f->first_hdr, f->first_hdr_len);
            out[3] &= (uint8_t)~0xC0;   /* clear F + L flags */
            memcpy(out + f->first_hdr_len, f->buf, f->span);
            *out_len = f->first_hdr_len + f->span;
            memset(f, 0, sizeof(*f));
            CW_LOG_I("Reassembled fragmented control message (frag_id=%u, %zu bytes)",
                   hdr->frag_id, *out_len);
            return FRAG_COMPLETE;
        }
    }

    return FRAG_NEED_MORE;
}

static int pack_join_resp_wrapper(cw_buf_t *tx)
{
    cw_join_response_t resp = {
        .result_code = CW_RESULT_SUCCESS,
        .ac_name     = "CAPWAP-AC-01",
        .ecn_support = 1,
        .local_ipv4  = { .ipv4_addr = 0x7F000001 }, /* 127.0.0.1 */
        .ac_descriptor = {
            .stations    = 0,
            .limit       = CW_AC_MAX_STATIONS,
            .active_wtps = connected_wtps(),
            .max_wtps    = CW_AC_MAX_WTPS,
            .security    = 0x04, /* PSK */
            .rmac_field  = 1,
            .dtls_policy = 0x02, /* Clear text data supported */
            .hw_version  = { .vendor_id = 23, .type = 4, .value = "AC-HW-1.0" },
            .sw_version  = { .vendor_id = 23, .type = 5, .value = "AC-SW-2.0" },
        },
        .radio_count = 1,
        .radios[0]   = { .radio_id = 1, .radio_type = 0x04 | 0x08 },
    };
    return cw_join_response_put(tx, &resp);
}

static int pack_discovery_resp_wrapper(cw_buf_t *tx)
{
    return cw_discovery_response_put(tx, (uint16_t)connected_wtps(),
                                     CW_AC_MAX_WTPS);
}

static int pack_config_resp_wrapper(cw_buf_t *tx)
{
    cw_config_status_resp_t resp = {
        .discovery_interval = 5,
        .echo_interval      = 2, /* 2s for fast lab testing */
        .idle_timeout       = 300,
        .wtp_fallback       = 1,
        .ac_ipv4_count      = 1,
        .ac_ipv4_list[0]    = 0x7F000001,
        .radio_count        = 1,
        .decrypt_periods[0] = { .radio_id = 1, .report_interval = 60 },
    };
    return cw_config_status_resp_put(tx, &resp);
}

static int pack_change_state_resp_wrapper(cw_buf_t *tx)
{
    cw_change_state_event_resp_t resp = { .result_code = CW_RESULT_SUCCESS };
    return cw_change_state_event_resp_put(tx, &resp);
}

/* Send an error Response to a Request that failed a §4.5.1.5 check, carrying
 * only the given Result Code element. req_type is the Request message type;
 * the Response is its even successor. */
static void send_ctl_error(int sock, uint32_t req_type, uint8_t seq, uint8_t rid,
                           const struct sockaddr_storage *peer, socklen_t peer_len,
                           uint32_t result_code)
{
    cw_buf_t tx;
    cw_pkt_t pkt;
    uint8_t out[CW_PACKET_SIZE];

    pkt.cw_hdr = CW_HDR_INIT(rid, CW_WBID_DOT11, 0);
    pkt.ctrl_hdr = CW_CTRL_INIT(req_type + 1, seq);

    cw_buf_init(&tx, out, sizeof(out));

    if (cw_hdr_put(&tx, &pkt.cw_hdr) < 0)
        return;

    size_t ctrl_start = tx.offset;

    if (cw_ctrl_hdr_put(&tx, &pkt.ctrl_hdr) < 0)
        return;

    if (cw_tlv_put32(&tx, CW_MSG_ELEM_RESULT_CODE, result_code) < 0)
        return;

    if (cw_ctrl_hdr_patch_len(&tx, ctrl_start) < 0)
        return;

    sendto(sock, tx.data, tx.offset, 0, (const struct sockaddr *)peer, peer_len);
}

/* Write a decapsulated Ethernet frame (uplink: WTP -> AC -> wired) out to the
 * TAP interface. Returns 1 on success, 0 if there is no TAP, -1 on error. */
static int data_forward_to_tap(int tapfd, const uint8_t *frame, size_t len)
{
    ssize_t w;

    if (len < 14) { /* drop sub-Ethernet garbage */
        CW_LOG_D("tap: dropped short frame (%zu bytes)", len);
        return -1;
    }
    if ((w = write(tapfd, frame, len)) < 0 && errno == EAGAIN)
        return 0; /* non-blocking full; silently drop like a busy tap */
    if (w < 0) {
        CW_LOG_E("tap: write failed (%s)", strerror(errno));
        return -1;
    }
    CW_LOG_I("tap: forwarded %zd bytes to wired side", w);
    return 1;
}

/* Encapsulate `frame` (len bytes) and send it to one WTP peer's data socket.
 * Updates that peer's downlink counters. Returns 1 on success, 0 otherwise. */
static int data_send_to_peer(int dsock, wtp_peer_t *p, const uint8_t *frame, size_t len)
{
    cw_buf_t tx;
    uint8_t out[CW_PACKET_SIZE];

    cw_buf_init(&tx, out, sizeof(out));
    if (cw_data_frame_put(&tx, 0, false, (uint8_t *)frame, len) < 0)
        return 0; /* too large for one datagram */

    if (sendto(dsock, tx.data, tx.offset, 0,
               (const struct sockaddr *)&p->data_addr, p->data_len) !=
        (ssize_t)tx.offset)
        return 0;

    pcap_save_data_tx(&tx, "ac.pcap");
    p->data_frames_tx++;
    p->data_bytes_tx += len;
    return 1;
}

/* Downlink forwarding policy (wired -> AC -> WTP), RFC 5415 §4.6.2 bridee:
 *  - broadcast dest                   -> flood to every bound RUN peer
 *  - known-unicast dest (learned MAC) -> send to the owning peer only
 *  - unknown-unicast dest             -> flood to every bound RUN peer
 * Frames are never sent back to the peer they originated from (no reflection);
 * downlink source is inferred from the learned station table where possible.
 * Returns number of peers the frame was sent to. */
static int data_forward_to_wtps(int dsock, const uint8_t *frame, size_t len,
                                const wtp_peer_t *origin, bool wired_learn)
{
    int sent = 0;
    const uint8_t *dst_mac = frame;      /* bytes 0..5 */
    const uint8_t *src_mac = frame + 6;  /* bytes 6..11 */
    bool is_bcast = memcmp(dst_mac, (const uint8_t[]){ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff }, 6) == 0;

    if (len < 14)
        return 0;
    if (wired_learn && !is_bcast)
        station_learn(NULL, src_mac);   /* peer=NULL marks a wired-side station */

    pthread_mutex_lock(&g_peers_lock);
    wtp_peer_t *dest_peer = is_bcast ? NULL : station_lookup_locked(dst_mac);
    for (size_t i = 0; i < MAX_WTP_PEERS; i++) {
        wtp_peer_t *p = &g_peers[i];
        if (!p->in_use || !p->data_bound || p->state != CW_STATE_RUN)
            continue;
        if (p == origin)                /* no reflection */
            continue;
        if (dest_peer && p != dest_peer) /* known unicast -> only owner */
            continue;
        if (data_send_to_peer(dsock, p, frame, len))
            sent++;
    }
    pthread_mutex_unlock(&g_peers_lock);
    return sent;
}

/* Data-plane listener: binds UDP 5247, echoes data keep-alives (K=1 -> K=0),
 * and bridges 802.3 frames between the WTP data channel and a TAP interface
 * when one is configured via CW_AC_TAP (uplink decap+forward, downlink
 * encap+broadcast). Runs standalone so the control loop is unaffected. */
static void *data_plane_thread(void *arg)
{
    (void)arg;
    int opt = 0;
    ac_ctx_t *ac = (ac_ctx_t*)arg;
    struct sockaddr_in6 daddr = {
        .sin6_family = AF_INET6,
        .sin6_port   = htons(CW_DATA_UDP_PORT),
        .sin6_addr   = in6addr_any,
    };

    if ((ac->data_sock = socket(AF_INET6, SOCK_DGRAM, 0)) < 0) {
        CW_LOG_E("data socket (v6)");
        return NULL;
    }

    /* TODO: pro'ly need to check return value of called functions below... */
    setsockopt(ac->data_sock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    setsockopt(ac->data_sock, IPPROTO_IPV6, IPV6_V6ONLY, &opt, sizeof(opt)); /* dual-stack */


    if (bind(ac->data_sock, (struct sockaddr *)&daddr, sizeof(daddr)) < 0) {
        CW_LOG_E("data bind (v6)");
        close(ac->data_sock);
        return NULL;
    }

    CW_LOG_I("Data plane listening dual-stack on port %d...", CW_DATA_UDP_PORT);

    /* Optional TAP/bridge endpoint (CW_AC_TAP). Without it the AC still echoes
     * keep-alives and just logs decapsulated frames, preserving prior behavior. */
    int tapfd = -1;
    char ifname[IFNAMSIZ];
    const char *tap_name = getenv("CW_AC_TAP");
    if (tap_name) {
        tapfd = tap_open(tap_name, ifname, sizeof(ifname));
        if (tapfd >= 0)
            CW_LOG_I("Data plane bridged to TAP '%s'", ifname);
        else
            CW_LOG_W("CW_AC_TAP=%s set but TAP unavailable; data not bridged (still logging)",
                   tap_name);
    } else {
        CW_LOG_I("No CW_AC_TAP set; data frames are decapsulated and logged only");
    }

    struct timeval rcv_tv = { .tv_sec = 1, .tv_usec = 0 };
    setsockopt(ac->data_sock, SOL_SOCKET, SO_RCVTIMEO, &rcv_tv, sizeof(rcv_tv));

    while (1) {
        ssize_t n;
        cw_buf_t rx;
        cw_hdr_t hdr;
        //wtp_peer_t *wtp = NULL; /* WTP peer, pointer to WTP-peer table  */
        uint8_t in[CW_PACKET_SIZE];
        struct sockaddr_storage peer;
        socklen_t peer_len = sizeof(peer);

        if ((n = recvfrom(ac->data_sock, in, sizeof(in), 0, (struct sockaddr *)&peer, &peer_len)) > 0) {
            cw_buf_init(&rx, in, (size_t)n);

            /* Capture the raw data-plane datagram (both K=1 keep-alives and
             * K=0 bridge frames, incl. STA<->STA traffic) into the shared
             * pcap file, port 5247. Captured BEFORE cw_hdr_get consumes the
             * transport header, so the whole datagram (header + body) is
             * written, mirroring the control-plane capture in handle_receive(). */
            rx.offset = (size_t)n;
            pcap_save_data_rx(&rx, "ac.pcap");
            rx.offset = 0;

            if (cw_hdr_get(&rx, &hdr) < 0) {
                CW_LOG_E("Malformed data plane header");
                continue;
            }

            if (hdr.flags & CW_HDR_FLAG_K) {
                /* K=1: keep-alive echo request; copy of the original logic. */
                uint8_t ka_sid[CW_SESSION_ID_LEN];
                bool has_sid = false;

                cw_buf_t rb = rx;
                uint16_t ka_elems_len;
                if (cw_buf_get16(&rb, &ka_elems_len) == 0) {
                    uint16_t type;
                    if (cw_tlv_get_bytes(&rb, &type, ka_sid, CW_SESSION_ID_LEN) == 0 &&
                        type == CW_MSG_ELEM_SESSION_ID)
                        has_sid = true;
                }

                pthread_mutex_lock(&g_peers_lock);
                wtp_peer_t *wtp = NULL;
                if (has_sid) {
                    for (size_t i = 0; i < MAX_WTP_PEERS; i++) {
                        if (g_peers[i].in_use &&
                            memcmp(g_peers[i].session_id, ka_sid, CW_SESSION_ID_LEN) == 0) {
                            wtp = &g_peers[i];
                            break;
                        }
                    }
                }
                if (!wtp) {
                    pthread_mutex_unlock(&g_peers_lock);
                    CW_LOG_I("<- Data keep-alive from UNKNOWN session -> dropped");
                    continue;
                }
                wtp->data_addr = peer;
                wtp->data_len  = peer_len;
                wtp->data_bound = true;
                pthread_mutex_unlock(&g_peers_lock);

                cw_hdr_t resp_hdr = CW_HDR_INIT(hdr.rid, hdr.wbid, 0);
                uint8_t out[CW_PACKET_SIZE];
                cw_buf_t tx;
                cw_buf_init(&tx, out, sizeof(out));
                if (cw_hdr_put(&tx, &resp_hdr) < 0)
                    continue;

                if (n > (ssize_t)(tx.offset)) {
                    size_t payload = (size_t)n - tx.offset;
                    memcpy(tx.data + tx.offset, in + tx.offset, payload);
                    tx.offset += payload;
                }

                ssize_t sent = sendto(ac->data_sock, tx.data, tx.offset, 0,
                                      (const struct sockaddr *)&peer, peer_len);
                if (sent < 0)
                    CW_LOG_E("data sendto");
                else {
                    pcap_save_data_tx(&tx, "ac.pcap");
                    CW_LOG_I("<- Data keep-alive (session %s), -> echoed (%zd bytes)",
                           wtp->wtp_name[0] ? wtp->wtp_name : "(unnamed)", sent);
                }
            } else {
                /* K=0: encapsulated bridge frame. T=0 (802.3) carries the raw
                 * Ethernet frame after the transport header; T=1 (native 802.11)
                 * needs 802.11->802.3 conversion and is out of scope here. */
                if (hdr.flags & CW_HDR_FLAG_T) {
                    CW_LOG_I("<- 802.11-tunneled frame (T=1) dropped: 802.3 mode only");
                    continue;
                }
                wtp_peer_t *fpeer = peer_find_by_data_addr(&peer);
                if (!fpeer) {
                    CW_LOG_I("<- Data frame from UNKNOWN/unbound sender -> dropped");
                    continue;
                }
                const uint8_t *frame = in + rx.offset;
                size_t frame_len = (size_t)n - (size_t)rx.offset;
                if (frame_len < 14) {
                    fpeer->data_frames_dropped++;
                    CW_LOG_D("<- short data frame (%zu bytes) dropped", frame_len);
                    continue;
                }
                /* Learn the station behind this WTP for downlink steering. */
                station_learn(fpeer, frame + 6);
                fpeer->data_frames_rx++;
                fpeer->data_bytes_rx += frame_len;
                CW_LOG_I("<- Data frame (%zu bytes) from %s (frames_rx=%llu)",
                       frame_len, fpeer->wtp_name[0] ? fpeer->wtp_name : "(unnamed)",
                       (unsigned long long)fpeer->data_frames_rx);
                /* Inter-WTP forwarding: steer the frame to the WTP that owns
                 * the destination station (learned on the reverse path), so a
                 * station behind one WTP can reach a station behind another
                 * across the AC. Unknown/broadcast dest -> flood every other
                 * bound RUN WTP; never reflect back to the origin. */
                int fwd = data_forward_to_wtps(ac->data_sock, frame, frame_len, fpeer, false);
                CW_LOG_D("  -> forwarded to %d WTP(s) (inter-WTP uplink steering)", fwd);
                /* If a wired-side TAP is configured, also bridge there so one
                 * AC can serve both WTP-to-WTP and WTP-to-wired traffic. */
                if (tapfd >= 0) {
                    int tfwd = data_forward_to_tap(tapfd, frame, frame_len);
                    fwd = (fwd > 0) || (tfwd > 0);
                }
                if (!fwd)
                    fpeer->data_frames_dropped++;
            }
        }

        /* Downlink: pull frames the wired side injected into the TAP and send
         * them to every bound RUN WTP (dest-MAC steering). */
        if (tapfd >= 0) {
            for (;;) {
                uint8_t frame[CW_PACKET_SIZE];
                ssize_t r = read(tapfd, frame, sizeof(frame));
                if (r <= 0)
                    break; /* nothing more (EAGAIN or EOF) */
                int sent = data_forward_to_wtps(ac->data_sock, frame, (size_t)r, NULL, true);
                CW_LOG_I("<- TAP frame (%zd bytes) -> sent to %d WTP(s)", r, sent);
            }
        }
    }
}

/* ------------------------------------------------------------------ *
 * Local CLI interface for the CLI.
 *
 * The daemon exposes its live state (AC status + attached WTPs and their
 * states) over a local Unix-domain stream socket so a separate CLI process
 * can query it without touching the CAPWAP control plane (UDP 5246). The
 * socket path is configurable via CW_AC_CLI_SOCK and defaults to
 * /tmp/capwap-ac.sock. Only a trusted local client should use it.
 * ------------------------------------------------------------------ */

#define AC_CLI_SOCK_DEFAULT "/tmp/capwap-ac.sock"
#define AC_CLI_BACKLOG      4

/* TODO: Move to libcapwap */
/* Map a CAPWAP protocol state to a human-readable name. Local copy so the
 * daemon does not depend on the partial libcapwap names array. */
static const char *state_name_to_str(uint32_t state)
{
    switch (state) {
    case CW_STATE_IDLE:          return "IDLE";
    case CW_STATE_DISCOVERY:     return "DISCOVERY";
    case CW_STATE_SULKING:       return "SULKING";
    case CW_STATE_DTLS_SETUP:    return "DTLS_SETUP";
    case CW_STATE_AUTHORIZE:     return "AUTHORIZE";
    case CW_STATE_DTLS_CONNECT:  return "DTLS_CONNECT";
    case CW_STATE_JOIN:          return "JOIN";
    case CW_STATE_IMAGE_DATA:    return "IMAGE_DATA";
    case CW_STATE_CONFIGURE:     return "CONFIGURE";
    case CW_STATE_DATA_CHECK:    return "DATA_CHECK";
    case CW_STATE_RUN:           return "RUN";
    case CW_STATE_RESET:         return "RESET";
    case CW_STATE_DTLS_TEARDOWN: return "DTLS_TEARDOWN";
    case CW_STATE_DEAD:          return "DEAD";
    default:                     return "UNKNOWN";
    }
}

/* Serialize the AC + WTP state into `buf` as a NUL-terminated text payload.
 * Format (one field per line, value 'key=value' and WTP detail lines)
 * is designed to be trivial to parse from the CLI:
 *   AC-NAME=<ac name>
 *   MAX-WTPS=<capacity>
 *   ATTACHED-WTPS=<count>
 *   WTP-DETAIL=<name>|<state>|<ip[:port]>
 *   ...zero or more...
 * Caller must hold g_peers_lock. */
static size_t cli_serialize(char *buf, size_t buflen)
{
    size_t off = 0;
    int attached = 0;
    for (size_t i = 0; i < MAX_WTP_PEERS; i++) {
        if (g_peers[i].in_use &&
            g_peers[i].state >= CW_STATE_JOIN && g_peers[i].state <= CW_STATE_RUN)
            attached++;
    }

#define APPEND(fmt, ...)                                        \
    do {                                                          \
        int w = snprintf(buf + off, buflen - off, fmt "\n", ##__VA_ARGS__); \
        if (w < 0 || (size_t)w >= buflen - off)                   \
            return off;                                           \
        off += (size_t)w;                                         \
    } while (0)

    APPEND("AC-NAME=%s", "CAPWAP-AC-01");
    APPEND("MAX-WTPS=%d", MAX_WTP_PEERS);
    APPEND("ATTACHED-WTPS=%d", attached);
    for (size_t i = 0; i < MAX_WTP_PEERS; i++) {
        const wtp_peer_t *p = &g_peers[i];
        if (!p->in_use)
            continue;
        char ipbuf[INET6_ADDRSTRLEN];
        char portbuf[16];
        uint16_t port = 0;
        peer_addr_str(&p->ctrl_addr, ipbuf, sizeof(ipbuf));
        if (p->ctrl_addr.ss_family == AF_INET)
            port = ntohs(((const struct sockaddr_in *)&p->ctrl_addr)->sin_port);
        else
            port = ntohs(((const struct sockaddr_in6 *)&p->ctrl_addr)->sin6_port);
        snprintf(portbuf, sizeof(portbuf), "%u", port);
        APPEND("WTP-DETAIL=%s|%s|%s:%s",
               p->wtp_name[0] ? p->wtp_name : "(unnamed)",
               state_name_to_str(p->state),
               ipbuf, portbuf);
    }
#undef APPEND
    return off;
}

/* CLI socket thread: accept a CLI connection, read a one-line request,
 * and answer with the serialized status. Runs standalone so the control-plane
 * loop is unaffected by a slow or absent client. */
static void *cli_ac_thread(void *arg)
{
    struct sockaddr_un sa;
    ac_ctx_t *ac = (ac_ctx_t*)arg;
    const char *sockpath = getenv("CW_AC_CLI_SOCK");

    if (!sockpath || !*sockpath)
        sockpath = AC_CLI_SOCK_DEFAULT;

    if ((ac->cli_sock = socket(AF_UNIX, SOCK_STREAM, 0)) < 0) {
        CW_LOG_E("Failto to create CLI socket(AF_UNIX)");
        return NULL;
    }

    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    strncpy(sa.sun_path, sockpath, sizeof(sa.sun_path) - 1);

    unlink(sockpath);
    if (bind(ac->cli_sock, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        CW_LOG_E("Failed: CLI bind(%s)", sockpath);
        close(ac->cli_sock);
        return NULL;
    }
    /* The daemon may run as a different user than the acctl CLI (e.g. the
     * containerized acd runs as root while acctl runs on the host). Make the
     * socket world-writable after bind so the local CLI can connect. */
    (void)chmod(sockpath, 0666);
    if (listen(ac->cli_sock, AC_CLI_BACKLOG) < 0) {
        CW_LOG_E("Failed: CLI listen(%s)", sockpath);
        close(ac->cli_sock);
        return NULL;
    }

    CW_LOG_I("CLI socket ready: %s (query with 'build/acctl status')", sockpath);

    for (;;) {
        int cfd = accept(ac->cli_sock, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR)
                continue;
            CW_LOG_E("CLI accept");
            break;
        }

        /* Read the request line (simple, discard the rest). */
        char req[64];
        ssize_t nr = read(cfd, req, sizeof(req) - 1);
        if (nr > 0) {
            req[nr] = '\0';
            CW_LOG_D("CLI request: %.64s", req);
        }

        char out[8192];
        pthread_mutex_lock(&g_peers_lock);
        size_t len = cli_serialize(out, sizeof(out));
        pthread_mutex_unlock(&g_peers_lock);

        (void)write(cfd, out, len);
        close(cfd);
    }

    close(ac->cli_sock);
    unlink(sockpath);
    return NULL;
}

static int handle_discovery_req(ac_ctx_t ac, wtp_peer_t *wtp, cw_pkt_t pkt, cw_buf_t rx)
{
    wtp_peer_t *p = NULL;
    cw_discovery_req_t req;
    capwap_decode_result_t dr;

    if (!(p = peer_find_or_create(&wtp->ctrl_addr, wtp->ctrl_len))) {
        CW_LOG_W("<- Discovery Request: AC could not allocate peer. Drop silently");
        return 1;
    }

    if (handle_cached_duplicate(ac.ctrl_sock, p, &wtp->ctrl_addr, wtp->ctrl_len, pkt.ctrl_hdr.seq_num) != 0)
        return 1; /* duplicate resent from cache, or stale ignored */
    if (cw_discovery_request_get(&rx, &req, &dr) == 0) {
        CW_LOG_I("<- Discovery Request (seq=%u, model=%s)",
                pkt.ctrl_hdr.seq_num, req.board_data.model_num);
        if (p) {
            p->state = CW_STATE_DISCOVERY;
            p->seq_num = pkt.ctrl_hdr.seq_num;
        }
        send_ctrl_reply(ac.ctrl_sock, &wtp->ctrl_addr, wtp->ctrl_len,
                CW_CTRL_MSG_DISCOVERY_RES, pkt.ctrl_hdr.seq_num, pkt.cw_hdr.rid,
                pack_discovery_resp_wrapper, p);
        CW_LOG_I("-> Sent Discovery Response");
    } else if (dr == CAPWAP_DECODE_MISSING) {
        /* RFC5415 Section 4.6.35:
         * 1. Missing Mandatory Message Element -> Result 20;
         * 2. Unrecognized Message Element -> Result 21;
         * 3. malformed -> discard silently. TODO: where did it come from??*/
        send_ctl_error(ac.ctrl_sock, pkt.ctrl_hdr.msg_type, pkt.ctrl_hdr.seq_num, pkt.cw_hdr.rid, &wtp->ctrl_addr, wtp->ctrl_len,
                CW_RESULT_FAILURE_MISSING_MANDATORY_ELEM);
        CW_LOG_I("<- Discovery Request (seq=%u) missing mandatory element", pkt.ctrl_hdr.seq_num);
    }
    else if (dr == CAPWAP_DECODE_UNKNOWN) {
        send_ctl_error(ac.ctrl_sock, pkt.ctrl_hdr.msg_type, pkt.ctrl_hdr.seq_num, pkt.cw_hdr.rid, &wtp->ctrl_addr, wtp->ctrl_len,
                CW_RESULT_FAILURE_UNRECOGNIZED_ELEM);
        CW_LOG_I("<- Discovery Request (seq=%u) had unrecognized element", pkt.ctrl_hdr.seq_num);
    }
    return 0;
}

static int handle_primary_discovery_req(ac_ctx_t ac, wtp_peer_t *wtp, cw_pkt_t pkt, cw_buf_t rx)
{
    /* RFC 5415 §5.3/§5.4: a Run-state WTP that lost its primary AC
     * probes for it with a Primary Discovery Request; the AC answers
     * with a Primary Discovery Response advertising its services. The
     * mandatory element set matches Discovery Request, so reuse that
     * parser; the Response reuses the AC Descriptor/Name builder. */
    cw_discovery_req_t preq;
    capwap_decode_result_t pdr;
    wtp_peer_t *p = peer_find(&wtp->ctrl_addr);           /* WTP already known (Run) */
    if (handle_cached_duplicate(ac.ctrl_sock, p, &wtp->ctrl_addr, wtp->ctrl_len, pkt.ctrl_hdr.seq_num) != 0)
        return 0;
    if (cw_discovery_request_get(&rx, &preq, &pdr) == 0) {
        CW_LOG_I("<- Primary Discovery Request (seq=%u, model=%s)",
                pkt.ctrl_hdr.seq_num, preq.board_data.model_num);
        if (p)
            p->seq_num = pkt.ctrl_hdr.seq_num;          /* keep the session intact */
        send_ctrl_reply(ac.ctrl_sock, &wtp->ctrl_addr, wtp->ctrl_len,
                CW_CTRL_MSG_PRIMARY_DISCOVERY_RES, pkt.ctrl_hdr.seq_num, pkt.cw_hdr.rid,
                pack_discovery_resp_wrapper, p);
        CW_LOG_I("-> Sent Primary Discovery Response (primary AC available)");
    } else {
        if (pdr == CAPWAP_DECODE_MISSING) {
            send_ctl_error(ac.ctrl_sock, pkt.ctrl_hdr.msg_type, pkt.ctrl_hdr.seq_num, pkt.cw_hdr.rid,
                    &wtp->ctrl_addr, wtp->ctrl_len,
                    CW_RESULT_FAILURE_MISSING_MANDATORY_ELEM);
            CW_LOG_I("<- Primary Discovery (seq=%u) missing mandatory element",
                    pkt.ctrl_hdr.seq_num);
        } else if (pdr == CAPWAP_DECODE_UNKNOWN) {
            send_ctl_error(ac.ctrl_sock, pkt.ctrl_hdr.msg_type, pkt.ctrl_hdr.seq_num, pkt.cw_hdr.rid,
                    &wtp->ctrl_addr, wtp->ctrl_len,
                    CW_RESULT_FAILURE_UNRECOGNIZED_ELEM);
            CW_LOG_I("<- Primary Discovery (seq=%u) had unrecognized element",
                    pkt.ctrl_hdr.seq_num);
        }
    }
    return 0;
}

static int handle_join_req(ac_ctx_t *ac, wtp_peer_t *wtp, cw_pkt_t pkt, cw_buf_t rx)
{
    cw_join_request_t req;
    capwap_decode_result_t dr;
    wtp_peer_t *p = peer_find_or_create(&wtp->ctrl_addr, wtp->ctrl_len);
    if (handle_cached_duplicate(ac->ctrl_sock, p, &wtp->ctrl_addr, wtp->ctrl_len, pkt.ctrl_hdr.seq_num) != 0)
        return 0; /* duplicate resent from cache, or stale ignored */
    if (cw_join_request_get(&rx, &req, &dr) == 0) {
        CW_LOG_I("<- Join Request (seq=%u, wtp=%s, loc=%s)",
                pkt.ctrl_hdr.seq_num, req.wtp_name, req.location_data);
        if (p) {
            pthread_mutex_lock(&g_peers_lock);
            p->state = CW_STATE_JOIN;
            p->seq_num = pkt.ctrl_hdr.seq_num;
            memcpy(p->session_id, req.session_id, CW_SESSION_ID_LEN);
            strncpy(p->wtp_name, req.wtp_name, sizeof(p->wtp_name) - 1);
            p->wtp_name[sizeof(p->wtp_name) - 1] = '\0';
            /* Learn the WTP's radio set for RID bookkeeping (§3.4). */
            learn_wtp_radios(p, &req);
            pthread_mutex_unlock(&g_peers_lock);
        }
        send_ctrl_reply(ac->ctrl_sock, &wtp->ctrl_addr, wtp->ctrl_len,
                CW_CTRL_MSG_JOIN_RES, pkt.ctrl_hdr.seq_num, pkt.cw_hdr.rid,
                pack_join_resp_wrapper, p);
        {
            /* Radio summary for visibility in the control-plane log. */
            char rsum[96] = "";
            if (p)
                peer_radio_summary(p, rsum, sizeof(rsum));
            CW_LOG_I("-> Sent Join Response (Result=Success, active=%d/%d, radios=%s)",
                    connected_wtps(), MAX_WTP_PEERS, p ? rsum : "(none)");
        }
    } else if (dr == CAPWAP_DECODE_MISSING) {
        send_ctl_error(ac->ctrl_sock, pkt.ctrl_hdr.msg_type, pkt.ctrl_hdr.seq_num, pkt.cw_hdr.rid, &wtp->ctrl_addr, wtp->ctrl_len,
                CW_RESULT_FAILURE_MISSING_MANDATORY_ELEM);
        CW_LOG_I("<- Join Request (seq=%u) missing mandatory element",
                pkt.ctrl_hdr.seq_num);
    } else if (dr == CAPWAP_DECODE_UNKNOWN) {
        send_ctl_error(ac->ctrl_sock, pkt.ctrl_hdr.msg_type, pkt.ctrl_hdr.seq_num, pkt.cw_hdr.rid, &wtp->ctrl_addr, wtp->ctrl_len,
                CW_RESULT_FAILURE_UNRECOGNIZED_ELEM);
        CW_LOG_I("<- Join Request (seq=%u) had unrecognized element",
                pkt.ctrl_hdr.seq_num);
    } else if (connected_wtps() >= MAX_WTP_PEERS) {
        send_ctl_error(ac->ctrl_sock, pkt.ctrl_hdr.msg_type, pkt.ctrl_hdr.seq_num, pkt.cw_hdr.rid, &wtp->ctrl_addr, wtp->ctrl_len,
                CW_RESULT_JOIN_FAILURE_RESOURCE_DEPLETION);
        CW_LOG_I("<- Join Request (seq=%u): AC reached WTP limit",
                pkt.ctrl_hdr.seq_num);
    }

    /* TODO: add check for other Join Result Codes */

    return 0;
}

static int handle_configuration_status_req(ac_ctx_t ac, wtp_peer_t *wtp, cw_pkt_t pkt, cw_buf_t rx)
{
    cw_config_status_req_t req;
    capwap_decode_result_t dr;
    wtp_peer_t *p = peer_find(&wtp->ctrl_addr);
    if (handle_cached_duplicate(ac.ctrl_sock, p, &wtp->ctrl_addr, wtp->ctrl_len, pkt.ctrl_hdr.seq_num) != 0)
        return 0; /* duplicate resent from cache, or stale ignored */
    if (cw_config_status_req_get(&rx, &req, &dr) == 0) {
        CW_LOG_I("<- Config Status Request (seq=%u, ac=%s)",
                pkt.ctrl_hdr.seq_num, req.ac_name);
        for (int i = 0; i < req.tx_power_count; i++)
            CW_LOG_I("   radio %u TX power: %u dBm",
                    req.tx_powers[i].radio_id, req.tx_powers[i].tx_power);
        for (int i = 0; i < req.tx_power_level_count; i++) {
            char levels[256] = "";
            size_t off = 0;
            for (uint16_t j = 0; j < req.tx_power_levels[i].num_levels && off < sizeof(levels) - 4; j++)
                off += (size_t)snprintf(levels + off, sizeof(levels) - off, "%s%u",
                        j ? " " : "", req.tx_power_levels[i].power_level[j]);
            CW_LOG_I("   radio %u TX power levels (%u): %s",
                    req.tx_power_levels[i].radio_id,
                    req.tx_power_levels[i].num_levels, levels);
        }
        if (p) {
            p->state = CW_STATE_CONFIGURE;
            p->seq_num = pkt.ctrl_hdr.seq_num;
        }
        send_ctrl_reply(ac.ctrl_sock, &wtp->ctrl_addr, wtp->ctrl_len,
                CW_CTRL_MSG_CONFIGURATION_STATUS_RES, pkt.ctrl_hdr.seq_num, pkt.cw_hdr.rid,
                pack_config_resp_wrapper, p);
        CW_LOG_I("-> Sent Config Status Response");
    } else if (dr == CAPWAP_DECODE_MISSING) {
        send_ctl_error(ac.ctrl_sock, pkt.ctrl_hdr.msg_type, pkt.ctrl_hdr.seq_num, pkt.cw_hdr.rid, &wtp->ctrl_addr, wtp->ctrl_len,
                CW_RESULT_FAILURE_MISSING_MANDATORY_ELEM);
        CW_LOG_I("<- Config Status (seq=%u) missing mandatory element",
                pkt.ctrl_hdr.seq_num);
    } else if (dr == CAPWAP_DECODE_UNKNOWN) {
        send_ctl_error(ac.ctrl_sock, pkt.ctrl_hdr.msg_type, pkt.ctrl_hdr.seq_num, pkt.cw_hdr.rid, &wtp->ctrl_addr, wtp->ctrl_len,
                CW_RESULT_FAILURE_UNRECOGNIZED_ELEM);
        CW_LOG_I("<- Config Status (seq=%u) had unrecognized element",
                pkt.ctrl_hdr.seq_num);
    }
    return 0;
}

static int handle_change_state_event_req(ac_ctx_t ac, wtp_peer_t *wtp, cw_pkt_t pkt, cw_buf_t rx)
{
    cw_change_state_event_req_t req;
    wtp_peer_t *p = peer_find(&wtp->ctrl_addr);
    if (handle_cached_duplicate(ac.ctrl_sock, p, &wtp->ctrl_addr, wtp->ctrl_len, pkt.ctrl_hdr.seq_num) != 0)
        return 0; /* duplicate resent from cache, or stale ignored */
    /* Multi-radio RID bookkeeping (§3.4): a radio-specific Change State
     * must address a radio the WTP advertised in Join (or RID 0, the
     * aggregate/WTP-wide form). Reject an unknown RID outright. */
    if (!rid_is_valid(p, pkt.cw_hdr.rid)) {
        CW_LOG_I("Change State (seq=%u) RID=%u not a known radio -> dropped",
                pkt.ctrl_hdr.seq_num, pkt.cw_hdr.rid);
        return 0;
    }
    if (cw_change_state_event_req_get(&rx, &req) == 0) {
        /* Validate each per-radio operational-state element too. */
        bool bad_radio = false;
        for (uint8_t i = 0; i < req.radio_count && !bad_radio; i++)
            if (!rid_is_valid(p, req.radios[i].radio_id))
                bad_radio = true;
        if (bad_radio) {
            CW_LOG_I("Change State (seq=%u) referenced an unknown radio -> dropped",
                    pkt.ctrl_hdr.seq_num);
            return 0;
        }
        CW_LOG_I("<- Change State Event Request (seq=%u, rid=%u, radios=%u)",
                pkt.ctrl_hdr.seq_num, pkt.cw_hdr.rid, req.radio_count);
        if (p) {
            /* The Change State exchange is now pending; it must complete
             * before ChangeStatePendingTimer (RFC 5415 §4.7.6) or the
             * session is removed in the next reap cycle. */
            pthread_mutex_lock(&g_peers_lock);
            p->state = CW_STATE_RUN;
            p->seq_num = pkt.ctrl_hdr.seq_num;
            p->cs_pending = true;
            p->cs_deadline_ms = now_ms() + (int64_t)CW_TIMER_CHANGE_STATE_PENDING * 1000;
            pthread_mutex_unlock(&g_peers_lock);
        }
        send_ctrl_reply(ac.ctrl_sock, &wtp->ctrl_addr, wtp->ctrl_len,
                CW_CTRL_MSG_CHANGE_STATE_EVENT_RES, pkt.ctrl_hdr.seq_num, pkt.cw_hdr.rid,
                pack_change_state_resp_wrapper, p);
        if (p)
            CW_LOG_I("-> WTP %s now in RUN (active=%d/%d)",
                    p->wtp_name[0] ? p->wtp_name : "(unnamed)",
                    connected_wtps(), MAX_WTP_PEERS);
        else
            CW_LOG_I("-> Sent Change State Event Response (WTP now in RUN)");
    }
    return 0;
}

static int handle_echo_req(ac_ctx_t ac, wtp_peer_t *wtp, cw_pkt_t pkt)
{
    wtp_peer_t *p = peer_find(&wtp->ctrl_addr);
    CW_LOG_I("<- Recv Echo Request (seq=%u)", pkt.ctrl_hdr.seq_num);
    if (p) {
        pthread_mutex_lock(&g_peers_lock);
        p->seq_num = pkt.ctrl_hdr.seq_num;
        /* An Echo Request from a WTP that was mid-Change-State proves the
         * exchange completed; clear the pending timer. Any other message
         * from a still-pending peer is left outstanding so it reaps. */
        p->cs_pending = false;
        pthread_mutex_unlock(&g_peers_lock);
    }
    send_ctrl_reply(ac.ctrl_sock, &wtp->ctrl_addr, wtp->ctrl_len,
            CW_CTRL_MSG_ECHO_RES, pkt.ctrl_hdr.seq_num, pkt.cw_hdr.rid,
            cw_echo_resp_put, p);
    CW_LOG_I("-> Sent Echo Response (seq=%u)", pkt.ctrl_hdr.seq_num);
    return 0;
}

/* Control-plane housekeeping, run once per control-socket receive timeout:
 * reap WTP sessions that stalled or went silent, discard abandoned fragment
 * sets, and retransmit responses that never got acknowledged (RFC 5415
 * §4.7.6/§4.8.1). Returns the number of sessions removed this tick. */
static int control_plane_housekeeping(int ctrl_sock)
{
    int removed = reap_expired_change_state();
    if (removed > 0)
        CW_LOG_I("WTP sessions removed after ChangeStatePendingTimer (active=%d/%d)",
               connected_wtps(), MAX_WTP_PEERS);

    int idle = reap_idle_peers();
    if (idle > 0)
        CW_LOG_I("WTP sessions removed after idle timeout (active=%d/%d)",
               connected_wtps(), MAX_WTP_PEERS);
    removed += idle;

    expire_stale_fragments();
    retransmit_stale_responses(ctrl_sock);

    return removed;
}

/* Parse a control-plane datagram's transport header and fragment-reassemble it
 * into a complete message. `pkt` and `in`/`n` are passed by pointer: a partially
 * reassembled fragmented datagram is fed back through the loop (RFC 5415
 * §3.4/§4.3) until the full message is assembled in `in`/`*n`. Returns:
 *   0  a complete datagram is ready in `in`; pkt->ctrl_hdr is parsed for dispatch
 *  -1  dropped (malformed header, held partial, or discarded fragment set) */
static int process_datagram(wtp_peer_t *wtp, cw_pkt_t *pkt,
                            uint8_t *in, ssize_t *n)
{
    int rv;

    do {
        cw_buf_t rx;
        uint8_t reasm[FRAG_REASM_SIZE]; /* assembled datagram handed to processing */

        /* rx wraps the raw datagram just received: data=in, capac=*n, offset=0.
         * Initialise it before use so offset points at the first byte. */
        cw_buf_init(&rx, in, (size_t)*n);

        /* Save incoming (rx) traffic from WTPs into ac.pcap. The datagram
         * is the full *n-byte buffer just received (offset is set to *n so
         * pcap_save captures every byte; it is reset before header parsing).
         * Outgoing AC responses are captured in send_ctrl_reply() into the
         * same ac.pcap file, so the one capture holds both directions. */
        rx.offset = (size_t)*n;
        pcap_save_rx(&rx, "ac.pcap");
        rx.offset = 0;

        if (cw_hdr_get(&rx, &pkt->cw_hdr) < 0) {
            CW_LOG_E("Malformed CAPWAP header");
            return -1;
        }

        /* Any datagram with a valid CAPWAP header proves the control channel is
         * up; refresh the sender's liveness timestamp for idle-session reaping. */
        peer_touch(&wtp->ctrl_addr);

        /* CAPWAP-level fragmentation (RFC 5415 §3.4/§4.3): a packet with the F
         * bit is a fragment and is combined (per peer + Fragment ID) before the
         * control header can be parsed. */
        if (pkt->cw_hdr.flags & CW_HDR_FLAG_F) {
            /* FIXME: if we find WTP-peer in here, why look for it again in
             * handle_discovery_req, and similar functions below?  */
            wtp_peer_t *p = peer_find_or_create(&wtp->ctrl_addr, wtp->ctrl_len);
            if (!p) {
                CW_LOG_E("Dropping fragment (table full)");
                return -1;
            }
            size_t out_len = 0;
            enum frag_result fr = process_fragment(p, &pkt->cw_hdr, in, (size_t)*n,
                                                   reasm, &out_len);
            if (fr != FRAG_COMPLETE)
                return -1; /* held, dropped, or malformed fragment set */
            if (out_len > CW_PACKET_SIZE) {
                CW_LOG_E("Reassembled control message too large (%zu)", out_len);
                return -1;
            }
            /* The reassembled datagram is no longer a fragment (process_fragment
             * cleared F/L), so rewrite `in` and loop to re-parse it as a whole. */
            memcpy(in, reasm, out_len);
            *n = (ssize_t)out_len;
            rv = 1;           /* re-run the loop on the finished datagram */
            continue;
        }

        if (cw_ctrl_hdr_get(&rx, &pkt->ctrl_hdr) < 0) {
            CW_LOG_E("Malformed CAPWAP header");
            return -1;
        }

        rv = 0;               /* complete, ready to dispatch */
    } while (rv == 1);

    return rv;
}

/* Dispatch a fully-parsed control message (transport + control headers already
 * read from `in`/`n` into pkt) to the appropriate per-message-type handler. */
static void dispatch_control_message(ac_ctx_t ac, wtp_peer_t *wtp,
                                     const cw_pkt_t *pkt, const uint8_t *in,
                                     size_t n)
{
    cw_buf_t rx;
    cw_buf_init(&rx, (uint8_t *)in, n);

    /* TODO: functions should return code status. What do to when error
     * occurs in one of them?  */
    switch (pkt->ctrl_hdr.msg_type) {
    case CW_CTRL_MSG_DISCOVERY_REQ: {
        handle_discovery_req(ac, wtp, *pkt, rx);
        break;
    }
    case CW_CTRL_MSG_PRIMARY_DISCOVERY_REQ: {
        handle_primary_discovery_req(ac, wtp, *pkt, rx);
        break;
    }
    case CW_CTRL_MSG_JOIN_REQ: {
        handle_join_req(&ac, wtp, *pkt, rx);
        break;
    }
    case CW_CTRL_MSG_CONFIGURATION_STATUS_REQ: {
        handle_configuration_status_req(ac, wtp, *pkt, rx);
        break;
    }
    case CW_CTRL_MSG_CHANGE_STATE_EVENT_REQ: {
        handle_change_state_event_req(ac, wtp, *pkt, rx);
        break;
    }
    case CW_CTRL_MSG_ECHO_REQ: {
        handle_echo_req(ac, wtp, *pkt);
        break;
    }
    default:
        /* TODO: maybe add some info like from who this malformed control
         * message came from?  */
        CW_LOG_W("Unknown message type: %u", pkt->ctrl_hdr.msg_type);
        break;
    }
}

int main(void)
{
    int opt_sock = 0;
    pthread_t cli_thread;
    pthread_t data_thread;
    ac_ctx_t ac = AC_CTX_INIT();
    ac_cfg_t cfg = AC_CFG_INIT();
    cw_pkt_t pkt = CW_PKT_INIT();
    wtp_peer_t wtp = AC_WTP_INIT();

    /* Bound the control recv so the loop can periodically reap expired
     * ChangeStatePendingTimer peers instead of blocking forever. */
    struct timeval rcv_tv = {
        .tv_sec  = AC_TIMER_GRANULARITY_MS / 1000,
        .tv_usec = (AC_TIMER_GRANULARITY_MS % 1000) * 1000,
    };
    struct sockaddr_in6 addr = {
        .sin6_family = AF_INET6,
        .sin6_port   = htons(CW_CTRL_UDP_PORT),
        .sin6_addr   = in6addr_any,          /* :: - accept all, incl. v4-mapped */
    };

    if (ac_config_parse(&cfg)) {
        /* NOTE: use fprintf() instead of CW_LOG_E() because config contains
         * debug flag needed for CW_LOG_INIT().  */
        fprintf(stderr, "AC: could not parse config file\n");
        return 1;
    }

    CW_LOG_INIT("AC", cfg.debug);

    /* Dual-stack control socket (RFC 5415 §3.1.1 transport): bind AF_INET6 on
     * the unspecified address with IPV6_V6ONLY=0, so native IPv6 peers (::1)
     * and IPv4 peers (127.0.0.1, seen as ::ffff:127.0.0.1) are both accepted. */
    if ((ac.ctrl_sock = socket(AF_INET6, SOCK_DGRAM, 0)) < 0) {
        CW_LOG_E("socket(AF_INET6)");
        return 1;
    }

    /* TODO: pro'ly need to check return values. */
    setsockopt(ac.ctrl_sock, SOL_SOCKET, SO_REUSEADDR, &opt_sock, sizeof(opt_sock));
    setsockopt(ac.ctrl_sock, IPPROTO_IPV6, IPV6_V6ONLY, &opt_sock, sizeof(opt_sock)); /* dual-stack */
    setsockopt(ac.ctrl_sock, SOL_SOCKET, SO_RCVTIMEO, &rcv_tv, sizeof(rcv_tv));

    if (bind(ac.ctrl_sock, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        CW_LOG_E("Failed: bind (v6)");
        close(ac.ctrl_sock);
        return 1;
    }

    CW_LOG_I("Listening dual-stack on port %d (IPv6 :: + IPv4 ::ffff)...", CW_CTRL_UDP_PORT);

    if (pthread_create(&data_thread, NULL, data_plane_thread, &ac) != 0) {
        CW_LOG_E("Failed pthread_create(data)");
        close(ac.ctrl_sock);
        return 1;
    }
    if (pthread_create(&cli_thread, NULL, cli_ac_thread, &ac) != 0) {
        CW_LOG_E("Failed pthread_create(cli)");
        close(ac.ctrl_sock);
        return 1;
    }

    while (1) {
        uint8_t in[CW_PACKET_SIZE];

        ssize_t n = recvfrom(ac.ctrl_sock, in, sizeof(in), 0, (struct sockaddr *)&wtp.ctrl_addr, &wtp.ctrl_len);

        /* On a timed-out recv, reap stale/exchange and idle sessions and keep
         * listening (a silent WTP that drops off the control channel is dropped
         * this way rather than leaking its peer slot). */
        if (n <= 0) {
            control_plane_housekeeping(ac.ctrl_sock);
            continue;
        }

        /* Parse the transport header, fragment-reassemble as needed, and
         * produce a complete datagram ready for dispatch. */
        if (process_datagram(&wtp, &pkt, in, &n) != 0)
            continue; /* not a complete/malformed control message */

        dispatch_control_message(ac, &wtp, &pkt, in, (size_t)n);
    }

    close(ac.ctrl_sock);
    return 0;
}
