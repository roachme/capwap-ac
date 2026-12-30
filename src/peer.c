#include "peer.h"
#include "../libcapwap/include/capwap/capwap.h"

/* TODO: pro'ly need to separate peer and station modules... */

/* TODO: Make these variables local to this module  */
wtp_peer_t g_peers[MAX_WTP_PEERS];
pthread_mutex_t g_peers_lock = PTHREAD_MUTEX_INITIALIZER;
station_ctx_t g_stations[MAX_STATION_ENTRIES];

/* TODO:  move it into another module cuz it's not directly related to peer module.  */
/* Monotonic clock in milliseconds (RFC 5415 timers need a wall independent of
 * clock adjustments). */
int64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* TODO:  move it into another module cuz it's not directly related to peer module.  */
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

/* Family-agnostic peer identity comparison. IPv4-mapped IPv6 addresses
 * (::ffff:a.b.c.d) are treated as equivalent to their IPv4 form, so a
 * dual-stack socket can match a v4 and a v4-mapped peer as one WTP. */
int peer_addr_cmp(const struct sockaddr_storage *a,
                         const struct sockaddr_storage *b)
{
    int fam_a = a->ss_family, fam_b = b->ss_family;
    const void *ip_a, *ip_b;
    uint16_t port_a, port_b;

    /* Flatten IPv4-mapped IPv6 (::ffff:a.b.c.d) to the IPv4 view. */
    if (fam_a == AF_INET6 &&
        IN6_IS_ADDR_V4MAPPED(&((const struct sockaddr_in6 *)a)->sin6_addr)) {
        fam_a = AF_INET;
        ip_a  = &((const struct sockaddr_in6 *)a)->sin6_addr.s6_addr[12];
        port_a = ntohs(((const struct sockaddr_in6 *)a)->sin6_port);
    } else if (fam_a == AF_INET) {
        ip_a  = &((const struct sockaddr_in *)a)->sin_addr;
        port_a = ntohs(((const struct sockaddr_in *)a)->sin_port);
    } else {
        ip_a  = &((const struct sockaddr_in6 *)a)->sin6_addr;
        port_a = ntohs(((const struct sockaddr_in6 *)a)->sin6_port);
    }

    if (fam_b == AF_INET6 &&
        IN6_IS_ADDR_V4MAPPED(&((const struct sockaddr_in6 *)b)->sin6_addr)) {
        fam_b = AF_INET;
        ip_b  = &((const struct sockaddr_in6 *)b)->sin6_addr.s6_addr[12];
        port_b = ntohs(((const struct sockaddr_in6 *)b)->sin6_port);
    } else if (fam_b == AF_INET) {
        ip_b  = &((const struct sockaddr_in *)b)->sin_addr;
        port_b = ntohs(((const struct sockaddr_in *)b)->sin_port);
    } else {
        ip_b  = &((const struct sockaddr_in6 *)b)->sin6_addr;
        port_b = ntohs(((const struct sockaddr_in6 *)b)->sin6_port);
    }

    if (fam_a != fam_b)
        return fam_a > fam_b ? 1 : -1;
    if (port_a != port_b)
        return port_a > port_b ? 1 : -1;
    if (fam_a == AF_INET)
        return memcmp(ip_a, ip_b, 4);
    return memcmp(ip_a, ip_b, 16);
}

/* Record liveness for the peer sending `addr`: any valid control datagram
 * proves the control channel is up, so a silent WTP (no Echo, no request) can
 * eventually be reaped by reap_idle_peers() instead of leaking its slot. */
void peer_touch(const struct sockaddr_storage *addr)
{
    pthread_mutex_lock(&g_peers_lock);
    for (size_t i = 0; i < MAX_WTP_PEERS; i++) {
        if (!g_peers[i].in_use)
            continue;
        if (peer_addr_cmp(&g_peers[i].addr, addr) == 0) {
            g_peers[i].last_rx_ms = now_ms();
            break;
        }
    }
    pthread_mutex_unlock(&g_peers_lock);
}

/* Format a peer address as "ip" into `out` (family-agnostic, for logging). */
void peer_addr_str(const struct sockaddr_storage *sa, char *out, size_t outlen)
{
    if (sa->ss_family == AF_INET) {
        const struct sockaddr_in *a = (const struct sockaddr_in *)sa;
        inet_ntop(AF_INET, &a->sin_addr, out, outlen);
    } else {
        const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)sa;
        inet_ntop(AF_INET6, &a->sin6_addr, out, outlen);
    }
}

wtp_peer_t *find_peer(const struct sockaddr_storage *addr)
{
    pthread_mutex_lock(&g_peers_lock);
    for (size_t i = 0; i < MAX_WTP_PEERS; i++) {
        if (!g_peers[i].in_use)
            continue;
        if (peer_addr_cmp(&g_peers[i].addr, addr) == 0) {
            pthread_mutex_unlock(&g_peers_lock);
            return &g_peers[i];
        }
    }
    pthread_mutex_unlock(&g_peers_lock);
    return NULL;
}

wtp_peer_t *find_peer_by_data_addr(const struct sockaddr_storage *addr)
{
    pthread_mutex_lock(&g_peers_lock);
    for (size_t i = 0; i < MAX_WTP_PEERS; i++) {
        if (!g_peers[i].in_use || !g_peers[i].data_bound)
            continue;
        if (peer_addr_cmp(&g_peers[i].data_addr, addr) == 0) {
            pthread_mutex_unlock(&g_peers_lock);
            return &g_peers[i];
        }
    }
    pthread_mutex_unlock(&g_peers_lock);
    return NULL;
}

wtp_peer_t *find_peer_or_create(const struct sockaddr_storage *addr, socklen_t addr_len)
{
    wtp_peer_t *p = NULL;

    pthread_mutex_lock(&g_peers_lock);
    for (size_t i = 0; i < MAX_WTP_PEERS; i++) {
        if (!g_peers[i].in_use)
            continue;
        if (peer_addr_cmp(&g_peers[i].addr, addr) == 0) {
            p = &g_peers[i];
            break;
        }
    }
    if (!p) {
        for (size_t i = 0; i < MAX_WTP_PEERS; i++) {
            if (g_peers[i].in_use)
                continue;
            memset(&g_peers[i], 0, sizeof(g_peers[i]));
            g_peers[i].in_use     = true;
            g_peers[i].addr       = *addr;
            g_peers[i].addr_len   = addr_len;
            g_peers[i].state      = CW_STATE_JOIN;
            p = &g_peers[i];
            break;
        }
    }
    pthread_mutex_unlock(&g_peers_lock);
    return p; /* NULL if table full */
}

/* Expire WTP sessions idle past their tolerance so a silently-disconnected
 * WTP cannot leak a peer-table slot (and an inflated "active WTP" count).
 *
 * - A RUN WTP must be heard from (it sends Echo Requests at EchoInterval, ~30s);
 *   silence past IdleTimeout (300s) means the control channel is gone.
 * - A peer still mid-join/config that never finished its exchange is reaped
 *   after WaitJoin (60s).
 * Peers with an in-flight exchange (rtx_armed, or a pending Change State) are
 * left to their own retransmission/reap timers so the two paths don't race.
 * Returns the number of sessions removed. */
int reap_idle_peers(void)
{
    int64_t now = now_ms();
    int removed = 0;

    pthread_mutex_lock(&g_peers_lock);
    for (size_t i = 0; i < MAX_WTP_PEERS; i++) {
        wtp_peer_t *p = &g_peers[i];
        if (!p->in_use || p->rtx_armed || p->cs_pending)
            continue;

        int64_t deadline_sec = (p->state >= CW_STATE_RUN)
                                   ? CW_TIMER_IDLE_TIMEOUT     /* RUN: IdleTimeout */
                                   : CW_TIMER_WAIT_JOIN;       /* pre-RUN: WaitJoin */
        if (now < p->last_rx_ms + (int64_t)deadline_sec * 1000)
            continue;

        char ipbuf[INET6_ADDRSTRLEN];
        peer_addr_str(&p->addr, ipbuf, sizeof(ipbuf));
        CW_LOG_I("Idle timeout (%ds) for %s WTP %s (ctrl %s) -> removing session",
               (int)deadline_sec, p->state >= CW_STATE_RUN ? "RUN" : "pre-RUN",
               p->wtp_name[0] ? p->wtp_name : "(unnamed)", ipbuf);
        station_flush_peer_locked(p);
        memset(p, 0, sizeof(*p));
        removed++;
    }
    pthread_mutex_unlock(&g_peers_lock);
    return removed;
}


/* Expire any peer whose Change State exchange has run past
 * ChangeStatePendingTimer (RFC 5415 §4.7.6). Returns the number removed. */
int reap_expired_change_state(void)
{
    int64_t now = now_ms();
    int removed = 0;

    pthread_mutex_lock(&g_peers_lock);
    for (size_t i = 0; i < MAX_WTP_PEERS; i++) {
        if (!g_peers[i].in_use || !g_peers[i].cs_pending)
            continue;
        if (now < g_peers[i].cs_deadline_ms)
            continue;
        char ipbuf[INET6_ADDRSTRLEN];
        peer_addr_str(&g_peers[i].addr, ipbuf, sizeof(ipbuf));
        CW_LOG_I("ChangeStatePendingTimer expired for WTP %s (ctrl %s) -> removing session",
               g_peers[i].wtp_name[0] ? g_peers[i].wtp_name : "(unnamed)", ipbuf);
        station_flush_peer_locked(&g_peers[i]);
        memset(&g_peers[i], 0, sizeof(g_peers[i]));
        removed++;
    }
    pthread_mutex_unlock(&g_peers_lock);
    return removed;
}

/* Clear per-peer fragment sets that have been idle past FRAG_REASM_TIMEOUT_MS,
 * so an abandoned/incomplete fragmented exchange cannot stall the slot. */
void expire_stale_fragments(void)
{
    int64_t now = now_ms();

    pthread_mutex_lock(&g_peers_lock);
    for (size_t i = 0; i < MAX_WTP_PEERS; i++) {
        if (!g_peers[i].in_use || !g_peers[i].frag.active)
            continue;
        if (now - (int64_t)g_peers[i].frag.last_ms < FRAG_REASM_TIMEOUT_MS)
            continue;
        CW_LOG_I("Fragment set (frag_id=%u) timed out for %s -> discarded",
               g_peers[i].frag.frag_id,
               g_peers[i].wtp_name[0] ? g_peers[i].wtp_name : "(unnamed)");
        memset(&g_peers[i].frag, 0, sizeof(g_peers[i].frag));
    }
    pthread_mutex_unlock(&g_peers_lock);
}



/* Control-channel retransmission (RFC 5415 §4.8.1/§4.8.3). Peers with a
 * cached Response that has gone unanswered for RetransmitInterval have it
 * resent, up to MaxRetransmissions; a peer that stays silent past that is
 * declared dead and the session torn down (matching the state machine's
 * session-loss path). Returns the number of live retransmissions performed.
 * `sock` is the bound control-plane socket used to resend. */
int retransmit_stale_responses(int sock)
{
    int64_t now = now_ms();
    int sent = 0;
    int removed = 0;

    pthread_mutex_lock(&g_peers_lock);
    for (size_t i = 0; i < MAX_WTP_PEERS; i++) {
        wtp_peer_t *p = &g_peers[i];
        if (!p->in_use || !p->rtx_armed || p->resp_cache_len == 0)
            continue;
        if (now < p->rtx_deadline_ms)
            continue;

        if (p->rtx_count >= CW_PROTO_VAR_MAX_RETRANSMISSIONS) {
            char ipbuf[INET6_ADDRSTRLEN];
            peer_addr_str(&p->addr, ipbuf, sizeof(ipbuf));
            CW_LOG_I("MaxRetransmissions exceeded for WTP %s (ctrl %s) -> removing session",
                   p->wtp_name[0] ? p->wtp_name : "(unnamed)", ipbuf);
            station_flush_peer_locked(p);
            memset(p, 0, sizeof(*p));
            removed++;
            continue;
        }

        sendto(sock, p->resp_cache, p->resp_cache_len, 0,
               (const struct sockaddr *)&p->addr, p->addr_len);
        p->rtx_count++;
        p->rtx_deadline_ms = now + (int64_t)CW_TIMER_RETRANSMIT_INTERVAL * 1000;
        CW_LOG_I("-> Retransmit Response (seq=%u, attempt %u/%u) to %s",
               p->seq_num, p->rtx_count, CW_PROTO_VAR_MAX_RETRANSMISSIONS,
               p->wtp_name[0] ? p->wtp_name : "(unnamed)");
        sent++;
    }
    pthread_mutex_unlock(&g_peers_lock);

    if (removed > 0)
        CW_LOG_I("Sessions removed after MaxRetransmissions (active=%d/%d)",
               connected_wtps(), MAX_WTP_PEERS);
    return sent;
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
