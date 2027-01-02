/**
 * @file peer.c
 * @brief WTP peer-session management for the AC (control plane).
 *
 * Implements the @ref wtp_peer_t table: peer identity and lookup, liveness and
 * idle reaping, ChangeState enforcement, fragment-set expiry, and reliable
 * control-delivery retransmission. The peer table is guarded by
 * @ref g_peers_lock, which is also used by the station table (see @c sta.c).
 */
#include <string.h>
#include <stdbool.h>
#include <pthread.h>
#include <arpa/inet.h>

#include "peer.h"
#include "sta.h"
#include "util.h"
#include "../capwap-lib/include/capwap/capwap.h"

wtp_peer_t g_peers[MAX_WTP_PEERS];
pthread_mutex_t g_peers_lock = PTHREAD_MUTEX_INITIALIZER;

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

/**
 * @brief Record liveness for the peer sending `addr`.
 *
 * Any valid control datagram proves the control channel is up, so a silent WTP
 * (no Echo, no request) can eventually be reaped by reap_idle_peers() instead
 * of leaking its slot.
 */
void peer_touch(const struct sockaddr_storage *addr)
{
    pthread_mutex_lock(&g_peers_lock);
    for (size_t i = 0; i < MAX_WTP_PEERS; i++) {
        if (!g_peers[i].in_use)
            continue;
        if (peer_addr_cmp(&g_peers[i].ctrl_addr, addr) == 0) {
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

wtp_peer_t *peer_find(const struct sockaddr_storage *addr)
{
    pthread_mutex_lock(&g_peers_lock);
    for (size_t i = 0; i < MAX_WTP_PEERS; i++) {
        if (!g_peers[i].in_use)
            continue;
        if (peer_addr_cmp(&g_peers[i].ctrl_addr, addr) == 0) {
            pthread_mutex_unlock(&g_peers_lock);
            return &g_peers[i];
        }
    }
    pthread_mutex_unlock(&g_peers_lock);
    return NULL;
}

wtp_peer_t *peer_find_by_data_addr(const struct sockaddr_storage *addr)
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

wtp_peer_t *peer_get(const struct sockaddr_storage *addr, socklen_t addr_len)
{
    wtp_peer_t *p = NULL;

    pthread_mutex_lock(&g_peers_lock);
    if ((p = peer_find(addr)) != NULL)
        return p;

    for (size_t i = 0; i < MAX_WTP_PEERS; i++) {
        if (g_peers[i].in_use)
            continue;
        memset(&g_peers[i], 0, sizeof(g_peers[i]));
        g_peers[i].in_use     = true;
        g_peers[i].ctrl_addr       = *addr;
        g_peers[i].ctrl_len   = addr_len;
        g_peers[i].state      = CW_STATE_JOIN;
        p = &g_peers[i];
        break;
    }
    pthread_mutex_unlock(&g_peers_lock);
    return p;
}

wtp_peer_t *peer_find_or_create(const struct sockaddr_storage *addr, socklen_t addr_len)
{
    wtp_peer_t *p = NULL;

    pthread_mutex_lock(&g_peers_lock);
    for (size_t i = 0; i < MAX_WTP_PEERS; i++) {
        if (!g_peers[i].in_use)
            continue;
        if (peer_addr_cmp(&g_peers[i].ctrl_addr, addr) == 0) {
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
            g_peers[i].ctrl_addr       = *addr;
            g_peers[i].ctrl_len   = addr_len;
            g_peers[i].state      = CW_STATE_JOIN;
            p = &g_peers[i];
            break;
        }
    }
    pthread_mutex_unlock(&g_peers_lock);
    return p; /* NULL if table full */
}

/**
 * @brief Expire WTP sessions idle past their tolerance.
 * @return number of sessions removed.
 *
 * A silently-disconnected WTP must not leak a peer-table slot (nor inflate the
 * "active WTP" count):
 * - A RUN WTP is heard from (Echo Requests at EchoInterval, ~30s); silence past
 *   IdleTimeout (300s) means the control channel is gone.
 * - A peer still mid-join/config that never finished is reaped after WaitJoin.
 *
 * Peers with an in-flight exchange (rtx_armed, or pending Change State) are left
 * to their own retransmission/reap timers so the two paths don't race.
 */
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
        peer_addr_str(&p->ctrl_addr, ipbuf, sizeof(ipbuf));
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


/**
 * @brief Expire any peer whose Change State exchange ran past its deadline.
 * @return number removed.
 *
 * Enforces ChangeStatePendingTimer (RFC 5415 §4.7.6).
 */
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
        peer_addr_str(&g_peers[i].ctrl_addr, ipbuf, sizeof(ipbuf));
        CW_LOG_I("ChangeStatePendingTimer expired for WTP %s (ctrl %s) -> removing session",
               g_peers[i].wtp_name[0] ? g_peers[i].wtp_name : "(unnamed)", ipbuf);
        station_flush_peer_locked(&g_peers[i]);
        memset(&g_peers[i], 0, sizeof(g_peers[i]));
        removed++;
    }
    pthread_mutex_unlock(&g_peers_lock);
    return removed;
}

/**
 * @brief Clear per-peer fragment sets idle past @ref FRAG_REASM_TIMEOUT_MS.
 *
 * An abandoned/incomplete fragmented exchange is discarded so it cannot stall
 * its peer slot.
 */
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

/**
 * @brief Retransmit cached responses that have gone unanswered.
 * @param sock the bound control-plane socket used to resend.
 * @return number of live retransmissions performed.
 *
 * Implements RFC 5415 §4.8.1/§4.8.3. A peer whose cached Response has gone
 * unanswered for RetransmitInterval has it resent, up to MaxRetransmissions; a
 * peer that stays silent past that is declared dead and its session torn down
 * (the state machine's session-loss path).
 */
int retransmit_stale_responses(int sock)
{
    int sent = 0;
    int removed = 0;
    int64_t now = now_ms();

    pthread_mutex_lock(&g_peers_lock);
    for (size_t i = 0; i < MAX_WTP_PEERS; i++) {
        wtp_peer_t *p = &g_peers[i];
        if (!p->in_use || !p->rtx_armed || p->resp_cache_len == 0)
            continue;
        if (now < p->rtx_deadline_ms)
            continue;

        if (p->rtx_count >= CW_PROTO_VAR_MAX_RETRANSMISSIONS) {
            char ipbuf[INET6_ADDRSTRLEN];
            peer_addr_str(&p->ctrl_addr, ipbuf, sizeof(ipbuf));
            CW_LOG_I("MaxRetransmissions exceeded for WTP %s (ctrl %s) -> removing session",
                   p->wtp_name[0] ? p->wtp_name : "(unnamed)", ipbuf);
            station_flush_peer_locked(p);
            memset(p, 0, sizeof(*p));
            removed++;
            continue;
        }

        sendto(sock, p->resp_cache, p->resp_cache_len, 0,
               (const struct sockaddr *)&p->ctrl_addr, p->ctrl_len);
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
