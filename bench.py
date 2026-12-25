#!/usr/bin/env python3
"""
Single-core Vanilla Memcached-SR vs BMC vs eBPF+kfunc vs Aegean benchmark.

This machine is the server. Client load generation is implemented here and
run over SSH. Run as a normal user (not sudo); privileged server steps
self-elevate.

  python3 bench.py --exp rw
  python3 bench.py --exp scale
  python3 bench.py --exp tcp
"""
from __future__ import print_function

import argparse
import getpass
import hashlib
import json
import os
import shlex
import signal
import subprocess
import sys
import time

try:
    import yaml
except ImportError:
    yaml = None

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.abspath(os.path.join(SCRIPT_DIR, "..", ".."))
CONFIG_PATH = os.path.join(ROOT_DIR, "config.yaml")
PROJECT_CONFIG_PATH = os.path.join(SCRIPT_DIR, "config.yaml")
RESULTS_DIR = os.path.join(SCRIPT_DIR, "results")
RESULTS_PATH = os.path.join(RESULTS_DIR, "results.json")

# NICs
SERVER_NIC = "eth1"
CLIENT_NIC = "eth1"

MC_PORT = 11211
MC_THREADS = 1
MC_MEMORY_MB = 4096
MC_CONNS = 4096
SYSTEMS = ("vanilla", "bmc", "kfunc", "kflex", "aegean", "aegean-tcp")
SYS_LABELS = {
    "vanilla": "Vanilla (Memcached-SR)",
    "bmc": "BMC",
    "kfunc": "eBPF+kfunc BMC",
    "kflex": "eBPF+arena KFlex",
    "aegean": "Aegean-BMC",
    "aegean-tcp": "Aegean-BMC-TCP",
}
SYS_TO_BMC_MODE = {
    "vanilla": "off",
    "bmc": "on",
    "kfunc": "kfunc",
    "kflex": "kflex",
    "aegean": "aegean",
    "aegean-tcp": "aegean-tcp",
}

MEMCACHED_BIN = os.path.join(SCRIPT_DIR, "vanilla", "memcached-sr", "memcached")
BMC_BIN = os.path.join(SCRIPT_DIR, "ebpf", "bmc")
KFUNC_KO = os.path.join(SCRIPT_DIR, "kfunc", "build", "kmod", "bmc_kfunc.ko")
KFUNC_USER_BIN = os.path.join(SCRIPT_DIR, "kfunc", "build", "bpf", "bmc_kfunc_user")
KFLEX_USER_BIN = os.path.join(SCRIPT_DIR, "kflex", "build", "bmc_arena_user")
AEGEAN_KO = os.path.join(ROOT_DIR, "aegean", "build", "core", "aegean.ko")
AEGEAN_NET_KO = os.path.join(ROOT_DIR, "aegean", "build", "core", "aegean_net.ko")
AEGEAN_UDP_KO = os.path.join(SCRIPT_DIR, "aegean-udp", "build", "ext_bmc.ko")
AEGEAN_TCP_KO = os.path.join(SCRIPT_DIR, "aegean-tcp", "build", "ext_bmc_tcp.ko")
STATE_FILE = "/tmp/bmc_server_state.json"
BMC_PIN_PATH = "/sys/fs/bpf/bmc_tx_filter"
KFUNC_PIN_PATH = "/sys/fs/bpf/bmc_kfunc_tx"
KFLEX_PIN_PATH = "/sys/fs/bpf/bmc_arena_tx"
BMC_STATS_PATH = "/tmp/bmc_stats.txt"
KFUNC_STATS_PATH = "/sys/kernel/debug/bmc_kfunc/stats"
AEGEAN_UDP_STATS_PATH = "/sys/kernel/debug/aegean_bmc/stats"
AEGEAN_TCP_STATS_PATH = "/sys/kernel/debug/aegean_bmc_tcp/stats"
BMC_LOG_PATH = "/tmp/bmc_loader.log"
KFUNC_LOG_PATH = "/tmp/bmc_kfunc_loader.log"
KFLEX_LOG_PATH = "/tmp/bmc_kflex_loader.log"
MC_LOG_PATH = "/tmp/bmc_memcached.log"

C_BENCH_SRC = r'''
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define MAX_LAT_SAMPLES 200000
#define KEY_LEN         16

enum proto_mode { PROTO_UDP = 0, PROTO_TCP = 1, PROTO_MIXED = 2 };

struct cfg {
    const char *server;
    int port;
    enum proto_mode proto;
    double set_ratio;
    int zipf;
    double zipf_s;
    int num_keys;
    int val_size;
    int batch_keys;
    int workers;
    int conns;
    int pipeline;
    double warmup_s;
    double duration_s;
    int timeout_ms;
    int json;
};

struct thread_res {
    uint64_t ok;
    uint64_t gets;
    uint64_t sets;
    uint64_t errors;
    uint64_t timeouts;
    uint32_t *lats_ns;
    size_t lat_cnt;
    size_t lat_cap;
};

struct worker_arg {
    int wid;
    const struct cfg *c;
    const double *cdf;
    struct sockaddr_in srv;
    struct thread_res res;
};

static inline uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static inline uint64_t xorshift64(uint64_t *s) {
    uint64_t x = *s;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *s = x;
    return x;
}

static inline double rand_unit(uint64_t *s) {
    return (double)(xorshift64(s) >> 11) * (1.0 / 9007199254740992.0);
}

static inline int pick_key(uint64_t *rng, const struct cfg *c, const double *cdf) {
    if (!cdf)
        return (int)(xorshift64(rng) % (uint64_t)c->num_keys);
    double u = rand_unit(rng);
    int lo = 0, hi = c->num_keys - 1;
    while (lo < hi) {
        int mid = (lo + hi) >> 1;
        if (cdf[mid] < u) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}

static inline void fmt_key(char *dst, int idx) {
    /* 16-byte key: key_000000000000 */
    static const char prefix[4] = {'k','e','y','_'};
    memcpy(dst, prefix, 4);
    for (int i = 15; i >= 4; i--) {
        dst[i] = (char)('0' + (idx % 10));
        idx /= 10;
    }
}

static int set_nonblock(int fd) {
    int fl = fcntl(fd, F_GETFL, 0);
    return fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

static int connect_tcp(const struct sockaddr_in *srv, int nonblock) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    struct timeval tv = { .tv_sec = 3, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    if (connect(fd, (const struct sockaddr *)srv, sizeof(*srv)) < 0) {
        close(fd);
        return -1;
    }
    if (nonblock) set_nonblock(fd);
    return fd;
}

static int send_all(int fd, const char *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = send(fd, buf + off, len - off, MSG_NOSIGNAL);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

/* Parse and consume `expected` Memcached TCP responses (VALUE..END\r\n or STORED\r\n) */
static int tcp_consume_responses(int fd, char *rbuf, size_t rcap, size_t *rlen, int expected) {
    int done = 0;
    while (done < expected) {
        size_t pos = 0;
        int progressed = 0;
        while (done < expected && pos < *rlen) {
            char *nl = memchr(rbuf + pos, '\n', *rlen - pos);
            if (!nl) break;
            size_t line_end = (size_t)(nl - rbuf) + 1;
            size_t line_len = line_end - pos;

            if (line_len >= 6 && memcmp(rbuf + pos, "STORED", 6) == 0) {
                pos = line_end;
                done++;
                progressed = 1;
            } else if (line_len >= 3 && memcmp(rbuf + pos, "END", 3) == 0) {
                pos = line_end;
                done++;
                progressed = 1;
            } else if (line_len >= 6 && memcmp(rbuf + pos, "VALUE ", 6) == 0) {
                /* VALUE <key> <flags> <bytes>\r\n<data>\r\n */
                char *p = rbuf + pos + 6;
                char *endp = rbuf + line_end;
                int spaces = 0;
                long vlen = -1;
                while (p < endp) {
                    if (*p == ' ') {
                        spaces++;
                        if (spaces == 2) {
                            vlen = strtol(p + 1, NULL, 10);
                            break;
                        }
                    }
                    p++;
                }
                if (vlen < 0) return -1;
                size_t need = line_end + (size_t)vlen + 2;
                if (need > *rlen) break;
                pos = need;
                progressed = 1;
            } else {
                /* NOT_FOUND / ERROR etc. */
                pos = line_end;
                done++;
                progressed = 1;
            }
        }
        if (pos > 0) {
            memmove(rbuf, rbuf + pos, *rlen - pos);
            *rlen -= pos;
        }
        if (done >= expected) break;
        if (*rlen >= rcap) return -1;
        ssize_t n = recv(fd, rbuf + *rlen, rcap - *rlen, 0);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            return -1;
        }
        *rlen += (size_t)n;
        (void)progressed;
    }
    return 0;
}

static int preload_keys_udp(const struct cfg *c, const struct sockaddr_in *srv) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        perror("preload udp socket");
        return -1;
    }
    if (connect(fd, (const struct sockaddr *)srv, sizeof(*srv)) < 0) {
        perror("preload udp connect");
        close(fd);
        return -1;
    }
    struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    char *val = malloc((size_t)c->val_size);
    memset(val, 'v', (size_t)c->val_size);
    unsigned char pkt[1450];
    unsigned char resp[2048];

    for (int i = 0; i < c->num_keys; i++) {
        char key[KEY_LEN + 1];
        fmt_key(key, i);
        key[KEY_LEN] = '\0';
        pkt[0] = 0; pkt[1] = 1;
        pkt[2] = 0; pkt[3] = 0;
        pkt[4] = 0; pkt[5] = 1;
        pkt[6] = 0; pkt[7] = 0;
        int hlen = snprintf((char *)(pkt + 8), sizeof(pkt) - 8,
                            "set %s 0 0 %d\r\n", key, c->val_size);
        size_t vlen = (size_t)c->val_size;
        memcpy(pkt + 8 + hlen, val, vlen);
        pkt[8 + hlen + vlen] = '\r';
        pkt[8 + hlen + vlen + 1] = '\n';
        size_t pkt_len = 8 + (size_t)hlen + vlen + 2;
        if (send(fd, pkt, pkt_len, 0) < 0) {
            perror("preload udp send");
            free(val); close(fd);
            return -1;
        }
        ssize_t n = recv(fd, resp, sizeof(resp), 0);
        if (n < 16 || memcmp(resp + 8, "STORED", 6) != 0) {
            fprintf(stderr, "Preload UDP SET failed at key %d\n", i);
            free(val); close(fd);
            return -1;
        }
    }

    free(val); close(fd);
    return 0;
}

static int preload_keys(const struct cfg *c, const struct sockaddr_in *srv) {
    if (c->proto == PROTO_UDP)
        return preload_keys_udp(c, srv);

    int fd = connect_tcp(srv, 0);
    if (fd < 0) {
        perror("preload connect");
        return -1;
    }
    char *val = malloc((size_t)c->val_size);
    memset(val, 'v', (size_t)c->val_size);

    const int batch = 64;
    size_t max_cmd = (size_t)c->val_size + 96;
    char *wbuf = malloc(max_cmd * (size_t)batch);
    char *rbuf = malloc(65536);
    size_t rlen = 0;

    for (int start = 0; start < c->num_keys; start += batch) {
        int end = start + batch;
        if (end > c->num_keys) end = c->num_keys;
        size_t woff = 0;
        for (int i = start; i < end; i++) {
            char key[KEY_LEN + 1];
            fmt_key(key, i);
            key[KEY_LEN] = '\0';
            woff += (size_t)snprintf(wbuf + woff, max_cmd, "set %s 0 0 %d\r\n", key, c->val_size);
            memcpy(wbuf + woff, val, (size_t)c->val_size);
            woff += (size_t)c->val_size;
            wbuf[woff++] = '\r';
            wbuf[woff++] = '\n';
        }
        if (send_all(fd, wbuf, woff) < 0 ||
            tcp_consume_responses(fd, rbuf, 65536, &rlen, end - start) < 0) {
            fprintf(stderr, "Preload failed at key %d\n", start);
            free(val); free(wbuf); free(rbuf); close(fd);
            return -1;
        }
    }

    free(val); free(wbuf); free(rbuf); close(fd);
    return 0;
}

#define UDP_MAX_BATCH   64
#define UDP_TX_BUF_SIZE 1450

struct udp_slot {
    int fd;
    uint16_t req_id;
    int inflight;
    uint64_t sent_ts[256];
    uint8_t  is_set[256];
    uint16_t rx_frags[256];
};

static inline int udp_send_batch(struct udp_slot *s, int count,
                                 const struct cfg *c, const double *cdf,
                                 const char *val_bytes,
                                 uint64_t *rng, uint64_t tnow,
                                 unsigned char (*tx_bufs)[UDP_TX_BUF_SIZE],
                                 struct iovec *tx_iov,
                                 struct mmsghdr *tx_msgs) {
    if (count <= 0) return 0;
    if (count > UDP_MAX_BATCH) count = UDP_MAX_BATCH;

    uint16_t base_id = s->req_id;
    int udp_set_enabled = (c->proto == PROTO_UDP && c->set_ratio > 0.0);
    uint8_t batch_is_set[UDP_MAX_BATCH];

    for (int k = 0; k < count; k++) {
        unsigned char *pkt = tx_bufs[k];
        uint16_t rid = (uint16_t)(base_id + k + 1);
        int kidx = pick_key(rng, c, cdf);
        size_t pkt_len;

        /* 8B Memcached UDP header */
        pkt[0] = (unsigned char)(rid >> 8);
        pkt[1] = (unsigned char)(rid & 0xFF);
        pkt[2] = 0; pkt[3] = 0;
        pkt[4] = 0; pkt[5] = 1;
        pkt[6] = 0; pkt[7] = 0;

        if (udp_set_enabled && rand_unit(rng) < c->set_ratio) {
            char key[KEY_LEN + 1];
            fmt_key(key, kidx);
            key[KEY_LEN] = '\0';
            int hlen = snprintf((char *)(pkt + 8), UDP_TX_BUF_SIZE - 8,
                                "set %s 0 0 %d\r\n", key, c->val_size);
            size_t vlen = (size_t)c->val_size;
            if (8 + (size_t)hlen + vlen + 2 > UDP_TX_BUF_SIZE)
                vlen = UDP_TX_BUF_SIZE - 8 - (size_t)hlen - 2;
            memcpy(pkt + 8 + hlen, val_bytes, vlen);
            pkt[8 + hlen + vlen]     = '\r';
            pkt[8 + hlen + vlen + 1] = '\n';
            pkt_len = 8 + (size_t)hlen + vlen + 2;
            batch_is_set[k] = 1;
        } else {
            /* 8B UDP hdr + "get " + B keys separated by ' ' + "\r\n" */
            int bk = c->batch_keys > 1 ? c->batch_keys : 1;
            if (bk > 30) bk = 30;
            pkt[8] = 'g'; pkt[9] = 'e'; pkt[10] = 't';
            size_t off = 11;
            for (int b = 0; b < bk; b++) {
                int ki = (b == 0) ? kidx : pick_key(rng, c, cdf);
                pkt[off++] = ' ';
                fmt_key((char *)(pkt + off), ki);
                off += KEY_LEN;
            }
            pkt[off++] = '\r';
            pkt[off++] = '\n';
            pkt_len = off;
            batch_is_set[k] = 0;
        }

        tx_iov[k].iov_base = pkt;
        tx_iov[k].iov_len = pkt_len;
        memset(&tx_msgs[k].msg_hdr, 0, sizeof(tx_msgs[k].msg_hdr));
        tx_msgs[k].msg_hdr.msg_iov = &tx_iov[k];
        tx_msgs[k].msg_hdr.msg_iovlen = 1;
    }

    int sent = sendmmsg(s->fd, tx_msgs, (unsigned int)count, MSG_DONTWAIT);
    if (sent <= 0) return 0;

    for (int k = 0; k < sent; k++) {
        uint16_t rid = (uint16_t)(base_id + k + 1);
        if (s->sent_ts[rid & 0xFF] == 0)
            s->inflight++;
        s->sent_ts[rid & 0xFF]  = tnow;
        s->is_set[rid & 0xFF]   = batch_is_set[k];
        s->rx_frags[rid & 0xFF] = 0;
    }
    s->req_id = (uint16_t)(base_id + sent);
    return sent;
}

static void record_lat(struct thread_res *r, uint64_t dt_ns, uint64_t stride) {
    if ((r->ok % stride) == 0 && r->lat_cnt < r->lat_cap)
        r->lats_ns[r->lat_cnt++] = (dt_ns > UINT32_MAX) ? UINT32_MAX : (uint32_t)dt_ns;
}

/* One blocking TCP SET, matching ../eBPF mixed client: UDP GET + TCP SET. */
static void mixed_tcp_set(int *tcp_fd, const struct sockaddr_in *srv,
                          const struct cfg *c, const double *cdf, uint64_t *rng,
                          char *tcp_wbuf, char *tcp_val, char *tcp_rbuf,
                          size_t *tcp_rlen, struct worker_arg *wa,
                          int recording, uint64_t stride) {
    int kidx = pick_key(rng, c, cdf);
    char key[KEY_LEN + 1];
    fmt_key(key, kidx);
    key[KEY_LEN] = '\0';
    size_t wlen = (size_t)snprintf(tcp_wbuf, 96, "set %s 0 0 %d\r\n", key, c->val_size);
    memcpy(tcp_wbuf + wlen, tcp_val, (size_t)c->val_size);
    wlen += (size_t)c->val_size;
    tcp_wbuf[wlen++] = '\r';
    tcp_wbuf[wlen++] = '\n';
    uint64_t st0 = now_ns();
    if (*tcp_fd >= 0 &&
        send_all(*tcp_fd, tcp_wbuf, wlen) == 0 &&
        tcp_consume_responses(*tcp_fd, tcp_rbuf, 4096, tcp_rlen, 1) == 0) {
        if (recording) {
            wa->res.ok++;
            wa->res.sets++;
            record_lat(&wa->res, now_ns() - st0, stride);
        }
    } else {
        if (recording) wa->res.errors++;
        if (*tcp_fd >= 0) close(*tcp_fd);
        *tcp_fd = connect_tcp(srv, 0);
        *tcp_rlen = 0;
    }
}

/* Fill a UDP slot up to `batch` outstanding GETs. In mixed mode, each logical
 * request is UDP GET or TCP SET with probability `set_ratio`, so 90:10 stays
 * 90% GET / 10% SET. TCP SET completes inline and does not occupy UDP inflight. */
static void refill_udp_slot(struct udp_slot *s, int batch, const struct cfg *c,
                            const double *cdf, const char *udp_val, uint64_t *rng,
                            unsigned char (*tx_bufs)[UDP_TX_BUF_SIZE],
                            struct iovec *tx_iov, struct mmsghdr *tx_msgs,
                            int *tcp_fd, const struct sockaddr_in *srv,
                            char *tcp_wbuf, char *tcp_val, char *tcp_rbuf,
                            size_t *tcp_rlen, struct worker_arg *wa,
                            int recording, uint64_t stride, uint64_t t_end) {
    int mixed = (c->proto == PROTO_MIXED && c->set_ratio > 0.0);
    while (s->inflight < batch) {
        if (now_ns() >= t_end) return;
        int room = batch - s->inflight;
        int gets = 0;
        if (!mixed) {
            udp_send_batch(s, room, c, cdf, udp_val, rng, now_ns(),
                           tx_bufs, tx_iov, tx_msgs);
            return;
        }
        for (int i = 0; i < room; i++) {
            if (rand_unit(rng) < c->set_ratio)
                mixed_tcp_set(tcp_fd, srv, c, cdf, rng, tcp_wbuf, tcp_val,
                              tcp_rbuf, tcp_rlen, wa, recording, stride);
            else
                gets++;
        }
        if (gets <= 0)
            continue;
        if (udp_send_batch(s, gets, c, cdf, udp_val, rng, now_ns(),
                           tx_bufs, tx_iov, tx_msgs) <= 0)
            return;
        return;
    }
}

static void *udp_or_mixed_worker(void *argp) {
    struct worker_arg *wa = argp;
    const struct cfg *c = wa->c;
    uint64_t rng = 0x9e3779b97f4a7c15ULL ^ ((uint64_t)(wa->wid + 1) * 0xbf58476d1ce4e5b9ULL);

    int ep = epoll_create1(0);
    int nslots = c->conns;
    int batch = c->pipeline > 0 ? c->pipeline : 1;
    if (batch > UDP_MAX_BATCH) batch = UDP_MAX_BATCH;

    struct udp_slot *slots = calloc((size_t)nslots, sizeof(*slots));
    struct epoll_event *events = calloc((size_t)nslots + 2, sizeof(*events));

    for (int i = 0; i < nslots; i++) {
        int fd = socket(AF_INET, SOCK_DGRAM, 0);
        set_nonblock(fd);
        int buf_sz = 4 << 20;
        setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buf_sz, sizeof(buf_sz));
        setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &buf_sz, sizeof(buf_sz));
        connect(fd, (const struct sockaddr *)&wa->srv, sizeof(wa->srv));
        slots[i].fd = fd;
        slots[i].req_id = (uint16_t)((wa->wid * 257 + i * 17) & 0xFFFF);
        struct epoll_event ev = { .events = EPOLLIN, .data.u32 = (uint32_t)i };
        epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev);
    }

    int tcp_fd = -1;
    char *tcp_val = NULL;
    char *tcp_wbuf = NULL;
    char *tcp_rbuf = NULL;
    size_t tcp_rlen = 0;
    if (c->proto == PROTO_MIXED && c->set_ratio > 0.0) {
        tcp_fd = connect_tcp(&wa->srv, 0);
        tcp_val = malloc((size_t)c->val_size);
        memset(tcp_val, 'x', (size_t)c->val_size);
        tcp_wbuf = malloc((size_t)c->val_size + 96);
        tcp_rbuf = malloc(4096);
    }

    char *udp_val = malloc((size_t)(c->val_size > 0 ? c->val_size : 1));
    memset(udp_val, 'v', (size_t)(c->val_size > 0 ? c->val_size : 1));

    unsigned char (*tx_bufs)[UDP_TX_BUF_SIZE] = malloc((size_t)UDP_MAX_BATCH * UDP_TX_BUF_SIZE);
    unsigned char (*rx_bufs)[2048] = malloc((size_t)UDP_MAX_BATCH * 2048);
    struct iovec   *tx_iov  = calloc(UDP_MAX_BATCH, sizeof(*tx_iov));
    struct iovec   *rx_iov  = calloc(UDP_MAX_BATCH, sizeof(*rx_iov));
    struct mmsghdr *tx_msgs = calloc(UDP_MAX_BATCH, sizeof(*tx_msgs));
    struct mmsghdr *rx_msgs = calloc(UDP_MAX_BATCH, sizeof(*rx_msgs));

    for (int k = 0; k < UDP_MAX_BATCH; k++) {
        rx_iov[k].iov_base = rx_bufs[k];
        rx_iov[k].iov_len  = 2048;
        rx_msgs[k].msg_hdr.msg_iov    = &rx_iov[k];
        rx_msgs[k].msg_hdr.msg_iovlen = 1;
    }

    uint64_t t_start = now_ns();
    uint64_t t_warmup = t_start + (uint64_t)(c->warmup_s * 1e9);
    uint64_t t_end = t_warmup + (uint64_t)(c->duration_s * 1e9);
    uint64_t timeout_ns = (uint64_t)c->timeout_ms * 1000000ULL;
    uint64_t last_sweep = t_start;
    uint64_t stride = 32;

    /* Kick off initial wave: UDP GET pipeline, plus TCP SET when proto=mixed */
    for (int i = 0; i < nslots; i++)
        refill_udp_slot(&slots[i], batch, c, wa->cdf, udp_val, &rng,
                        tx_bufs, tx_iov, tx_msgs, &tcp_fd, &wa->srv,
                        tcp_wbuf, tcp_val, tcp_rbuf, &tcp_rlen, wa,
                        0, stride, t_end);

    for (;;) {
        uint64_t tnow = now_ns();
        if (tnow >= t_end) break;

        int nfds = epoll_wait(ep, events, nslots, 1);
        tnow = now_ns();
        int recording = (tnow >= t_warmup && tnow < t_end);

        for (int e = 0; e < nfds; e++) {
            uint32_t idx = events[e].data.u32;
            struct udp_slot *s = &slots[idx];

            for (;;) {
                int n = recvmmsg(s->fd, rx_msgs, UDP_MAX_BATCH, MSG_DONTWAIT, NULL);
                if (n <= 0) break;
                uint64_t rnow = now_ns();

                for (int k = 0; k < n; k++) {
                    if (rx_msgs[k].msg_len < 8) continue;
                    unsigned char *rb = rx_bufs[k];
                    uint16_t rid = (uint16_t)(((uint16_t)rb[0] << 8) | rb[1]);
                    uint16_t ndgram = (uint16_t)(((uint16_t)rb[4] << 8) | rb[5]);
                    if (ndgram == 0) ndgram = 1;
                    uint64_t t0 = s->sent_ts[rid & 0xFF];
                    if (t0 != 0) {
                        uint16_t got = ++s->rx_frags[rid & 0xFF];
                        if (got < ndgram)
                            continue;
                        uint8_t was_set = s->is_set[rid & 0xFF];
                        uint64_t ops = was_set ? 1ULL : (uint64_t)(c->batch_keys > 1 ? c->batch_keys : 1);
                        s->sent_ts[rid & 0xFF] = 0;
                        s->rx_frags[rid & 0xFF] = 0;
                        if (s->inflight > 0) s->inflight--;
                        if (recording) {
                            wa->res.ok += ops;
                            if (was_set)
                                wa->res.sets += 1;
                            else
                                wa->res.gets += ops;
                            if (rnow >= t0)
                                record_lat(&wa->res, rnow - t0, stride);
                        }
                    }
                }

                if (s->inflight < batch)
                    refill_udp_slot(s, batch, c, wa->cdf, udp_val, &rng,
                                    tx_bufs, tx_iov, tx_msgs, &tcp_fd, &wa->srv,
                                    tcp_wbuf, tcp_val, tcp_rbuf, &tcp_rlen, wa,
                                    recording, stride, t_end);

                if (n < UDP_MAX_BATCH) break;
            }
        }

        /* Sweep timed-out UDP packets every 5ms so drops never stall concurrency */
        if (tnow - last_sweep >= 5000000ULL) {
            last_sweep = tnow;
            for (int i = 0; i < nslots; i++) {
                struct udp_slot *s = &slots[i];
                int expired = 0;
                for (int k = 0; k < 256; k++) {
                    uint64_t t0 = s->sent_ts[k];
                    if (t0 != 0 && tnow > t0 && (tnow - t0) > timeout_ns) {
                        s->sent_ts[k] = 0;
                        expired++;
                    }
                }
                if (expired > 0) {
                    if (recording) wa->res.timeouts += (uint64_t)expired;
                    s->inflight = (s->inflight > expired) ? (s->inflight - expired) : 0;
                }
                if (s->inflight < batch)
                    refill_udp_slot(s, batch, c, wa->cdf, udp_val, &rng,
                                    tx_bufs, tx_iov, tx_msgs, &tcp_fd, &wa->srv,
                                    tcp_wbuf, tcp_val, tcp_rbuf, &tcp_rlen, wa,
                                    recording, stride, t_end);
            }
        }
    }

    for (int i = 0; i < nslots; i++) close(slots[i].fd);
    if (tcp_fd >= 0) close(tcp_fd);
    close(ep);
    free(udp_val); free(tx_bufs); free(rx_bufs); free(tx_iov); free(rx_iov);
    free(tx_msgs); free(rx_msgs);
    free(slots); free(events); free(tcp_val); free(tcp_wbuf); free(tcp_rbuf);
    return NULL;
}

static void *tcp_worker(void *argp) {
    struct worker_arg *wa = argp;
    const struct cfg *c = wa->c;
    uint64_t rng = 0x9e3779b97f4a7c15ULL ^ ((uint64_t)(wa->wid + 1) * 0x94d049bb133111ebULL);

    int nconns = c->conns;
    int pipe = c->pipeline > 0 ? c->pipeline : 1;
    int *fds = calloc((size_t)nconns, sizeof(int));
    char **rbufs = calloc((size_t)nconns, sizeof(char *));
    size_t *rlens = calloc((size_t)nconns, sizeof(size_t));
    size_t rcap = (size_t)pipe * ((size_t)c->val_size + 128) + 8192;
    size_t wcap = (size_t)pipe * ((size_t)c->val_size + 128) + 4096;
    char *wbuf = malloc(wcap);
    char *val = malloc((size_t)c->val_size);
    memset(val, 'x', (size_t)c->val_size);

    for (int i = 0; i < nconns; i++) {
        fds[i] = connect_tcp(&wa->srv, 0);
        rbufs[i] = malloc(rcap);
    }

    uint64_t t_start = now_ns();
    uint64_t t_warmup = t_start + (uint64_t)(c->warmup_s * 1e9);
    uint64_t t_end = t_warmup + (uint64_t)(c->duration_s * 1e9);
    uint64_t stride = 4;

    while (now_ns() < t_end) {
        for (int ci = 0; ci < nconns; ci++) {
            uint64_t t0 = now_ns();
            if (t0 >= t_end) break;
            if (fds[ci] < 0) {
                fds[ci] = connect_tcp(&wa->srv, 0);
                rlens[ci] = 0;
                if (fds[ci] < 0) continue;
            }

            size_t woff = 0;
            int n_gets = 0, n_sets = 0;
            for (int p = 0; p < pipe; p++) {
                int kidx = pick_key(&rng, c, wa->cdf);
                char key[KEY_LEN + 1];
                fmt_key(key, kidx);
                key[KEY_LEN] = '\0';
                if (c->set_ratio > 0.0 && rand_unit(&rng) < c->set_ratio) {
                    woff += (size_t)snprintf(wbuf + woff, 96, "set %s 0 0 %d\r\n", key, c->val_size);
                    memcpy(wbuf + woff, val, (size_t)c->val_size);
                    woff += (size_t)c->val_size;
                    wbuf[woff++] = '\r'; wbuf[woff++] = '\n';
                    n_sets++;
                } else {
                    woff += (size_t)snprintf(wbuf + woff, 64, "get %s\r\n", key);
                    n_gets++;
                }
            }

            if (send_all(fds[ci], wbuf, woff) == 0 &&
                tcp_consume_responses(fds[ci], rbufs[ci], rcap, &rlens[ci], pipe) == 0) {
                uint64_t t1 = now_ns();
                if (t0 >= t_warmup) {
                    wa->res.ok += (uint64_t)pipe;
                    wa->res.gets += (uint64_t)n_gets;
                    wa->res.sets += (uint64_t)n_sets;
                    record_lat(&wa->res, t1 - t0, stride);
                }
            } else {
                if (t0 >= t_warmup) wa->res.errors += (uint64_t)pipe;
                close(fds[ci]);
                fds[ci] = -1;
                rlens[ci] = 0;
            }
        }
    }

    for (int i = 0; i < nconns; i++) {
        if (fds[i] >= 0) close(fds[i]);
        free(rbufs[i]);
    }
    free(fds); free(rbufs); free(rlens); free(wbuf); free(val);
    return NULL;
}

static int cmp_u32(const void *a, const void *b) {
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    return (x > y) - (x < y);
}

int main(int argc, char **argv) {
    struct cfg c = {
        .server = "127.0.0.1", .port = 11211, .proto = PROTO_UDP,
        .set_ratio = 0.0, .zipf = 1, .zipf_s = 0.99,
        .num_keys = 10000, .val_size = 32, .batch_keys = 1, .workers = 16,
        .conns = 16, .pipeline = 1, .warmup_s = 1.0, .duration_s = 10.0,
        .timeout_ms = 50, .json = 0,
    };

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--server") && i + 1 < argc) c.server = argv[++i];
        else if (!strcmp(argv[i], "--port") && i + 1 < argc) c.port = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--proto") && i + 1 < argc) {
            const char *p = argv[++i];
            if (!strcmp(p, "tcp")) c.proto = PROTO_TCP;
            else if (!strcmp(p, "mixed")) c.proto = PROTO_MIXED;
            else c.proto = PROTO_UDP;
        }
        else if (!strcmp(argv[i], "--set-ratio") && i + 1 < argc) c.set_ratio = atof(argv[++i]);
        else if (!strcmp(argv[i], "--dist") && i + 1 < argc) c.zipf = !strcmp(argv[++i], "zipf");
        else if (!strcmp(argv[i], "--zipf-s") && i + 1 < argc) c.zipf_s = atof(argv[++i]);
        else if (!strcmp(argv[i], "--keys") && i + 1 < argc) c.num_keys = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--val-size") && i + 1 < argc) c.val_size = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--batch-keys") && i + 1 < argc) c.batch_keys = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--workers") && i + 1 < argc) c.workers = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--conns") && i + 1 < argc) c.conns = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--pipeline") && i + 1 < argc) c.pipeline = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--warmup") && i + 1 < argc) c.warmup_s = atof(argv[++i]);
        else if (!strcmp(argv[i], "--duration") && i + 1 < argc) c.duration_s = atof(argv[++i]);
        else if (!strcmp(argv[i], "--timeout-ms") && i + 1 < argc) c.timeout_ms = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--json")) c.json = 1;
    }

    struct sockaddr_in srv;
    memset(&srv, 0, sizeof(srv));
    srv.sin_family = AF_INET;
    srv.sin_port = htons((uint16_t)c.port);
    if (inet_pton(AF_INET, c.server, &srv.sin_addr) != 1) {
        fprintf(stderr, "Invalid server IP: %s\n", c.server);
        return 1;
    }

    printf("[client] Preloading %d keys (%dB values) to %s:%d ...\n",
           c.num_keys, c.val_size, c.server, c.port);
    fflush(stdout);
    uint64_t p0 = now_ns();
    if (preload_keys(&c, &srv) < 0) return 1;
    printf("[client] Preload done in %.2fs\n", (double)(now_ns() - p0) / 1e9);

    double *cdf = NULL;
    if (c.zipf) {
        cdf = malloc(sizeof(double) * (size_t)c.num_keys);
        double tot = 0.0;
        for (int i = 0; i < c.num_keys; i++) tot += 1.0 / pow((double)(i + 1), c.zipf_s);
        double acc = 0.0;
        for (int i = 0; i < c.num_keys; i++) {
            acc += (1.0 / pow((double)(i + 1), c.zipf_s)) / tot;
            cdf[i] = acc;
        }
        cdf[c.num_keys - 1] = 1.0;
    }

    const char *pstr = c.proto == PROTO_TCP ? "tcp" : (c.proto == PROTO_MIXED ? "mixed" : "udp");
    int eff_pipe = c.pipeline > 0 ? c.pipeline : 1;
    if (c.proto != PROTO_TCP && eff_pipe > UDP_MAX_BATCH) eff_pipe = UDP_MAX_BATCH;
    int total_clients = c.workers * c.conns * eff_pipe;
    printf("[client] Benchmarking (C engine, sendmmsg/recvmmsg) proto=%s set_ratio=%.3f dist=%s "
           "workers=%d conns=%d pipeline=%d inflight=%d warmup=%.1fs duration=%.1fs ...\n",
           pstr, c.set_ratio, c.zipf ? "zipf" : "uniform",
           c.workers, c.conns, eff_pipe, total_clients, c.warmup_s, c.duration_s);
    fflush(stdout);

    pthread_t *tids = calloc((size_t)c.workers, sizeof(pthread_t));
    struct worker_arg *was = calloc((size_t)c.workers, sizeof(struct worker_arg));
    size_t per_cap = MAX_LAT_SAMPLES / (size_t)c.workers + 1;

    for (int i = 0; i < c.workers; i++) {
        was[i].wid = i;
        was[i].c = &c;
        was[i].cdf = cdf;
        was[i].srv = srv;
        was[i].res.lat_cap = per_cap;
        was[i].res.lats_ns = malloc(sizeof(uint32_t) * per_cap);
        pthread_create(&tids[i], NULL,
                       c.proto == PROTO_TCP ? tcp_worker : udp_or_mixed_worker,
                       &was[i]);
    }

    uint64_t total_ok = 0, total_gets = 0, total_sets = 0, total_err = 0, total_to = 0;
    size_t total_lats = 0;
    for (int i = 0; i < c.workers; i++) {
        pthread_join(tids[i], NULL);
        total_ok   += was[i].res.ok;
        total_gets += was[i].res.gets;
        total_sets += was[i].res.sets;
        total_err  += was[i].res.errors;
        total_to   += was[i].res.timeouts;
        total_lats += was[i].res.lat_cnt;
    }

    uint32_t *all = malloc(sizeof(uint32_t) * (total_lats ? total_lats : 1));
    size_t pos = 0;
    double sum_ns = 0.0;
    for (int i = 0; i < c.workers; i++) {
        for (size_t j = 0; j < was[i].res.lat_cnt; j++) {
            all[pos++] = was[i].res.lats_ns[j];
            sum_ns += (double)was[i].res.lats_ns[j];
        }
        free(was[i].res.lats_ns);
    }
    qsort(all, total_lats, sizeof(uint32_t), cmp_u32);

    double rps = (double)total_ok / c.duration_s;
    double avg_us  = total_lats ? (sum_ns / (double)total_lats) / 1000.0 : 0.0;
    double p50_us  = total_lats ? (double)all[(size_t)(total_lats * 0.50)] / 1000.0 : 0.0;
    double p95_us  = total_lats ? (double)all[(size_t)(total_lats * 0.95)] / 1000.0 : 0.0;
    double p99_us  = total_lats ? (double)all[(size_t)(total_lats * 0.99)] / 1000.0 : 0.0;
    double p999_us = total_lats ? (double)all[(size_t)(total_lats * 0.999)] / 1000.0 : 0.0;

    printf("\n=== Benchmark Result ===\n");
    printf("  Target     : %s:%d  (proto=%s, set_ratio=%.3f, dist=%s, inflight=%d)\n",
           c.server, c.port, pstr, c.set_ratio, c.zipf ? "zipf" : "uniform", total_clients);
    printf("  Completed  : %llu reqs (gets=%llu, sets=%llu, errors=%llu, timeouts=%llu)\n",
           (unsigned long long)total_ok, (unsigned long long)total_gets,
           (unsigned long long)total_sets, (unsigned long long)total_err,
           (unsigned long long)total_to);
    printf("  Throughput : %.1f RPS (%.2f KOPS / %.3f MOPS)\n", rps, rps / 1e3, rps / 1e6);
    printf("  Latency us : avg=%.1f  p50=%.1f  p95=%.1f  p99=%.1f  p99.9=%.1f\n",
           avg_us, p50_us, p95_us, p99_us, p999_us);

    if (c.json) {
        printf("JSON_RESULT:{\"server\":\"%s:%d\",\"proto\":\"%s\",\"set_ratio\":%.4f,"
               "\"dist\":\"%s\",\"workers\":%d,\"conns\":%d,\"pipeline\":%d,"
               "\"inflight\":%d,\"duration_s\":%.2f,\"requests\":%llu,\"gets\":%llu,"
               "\"sets\":%llu,\"errors\":%llu,\"timeouts\":%llu,\"rps\":%.1f,"
               "\"lat_avg_us\":%.1f,\"lat_p50_us\":%.1f,\"lat_p95_us\":%.1f,"
               "\"lat_p99_us\":%.1f,\"lat_p999_us\":%.1f}\n",
               c.server, c.port, pstr, c.set_ratio, c.zipf ? "zipf" : "uniform",
               c.workers, c.conns, c.pipeline, total_clients, c.duration_s,
               (unsigned long long)total_ok, (unsigned long long)total_gets,
               (unsigned long long)total_sets, (unsigned long long)total_err,
               (unsigned long long)total_to, rps, avg_us, p50_us, p95_us, p99_us, p999_us);
    }

    free(all); free(tids); free(was); free(cdf);
    return 0;
}
'''


def load_config():
    cfg = {}
    if yaml is not None and os.path.isfile(CONFIG_PATH):
        with open(CONFIG_PATH) as f:
            cfg = yaml.safe_load(f) or {}
    return cfg


def load_project_config():
    cfg = {}
    if yaml is not None and os.path.isfile(PROJECT_CONFIG_PATH):
        with open(PROJECT_CONFIG_PATH) as f:
            cfg = yaml.safe_load(f) or {}
    return cfg


def parse_exp_list(spec):
    experiments = []
    if spec is None:
        return experiments
    if isinstance(spec, (list, tuple)):
        parts = spec
    else:
        parts = str(spec).split(",")
    for part in parts:
        name = str(part).strip()
        if not name:
            continue
        if name not in ("rw", "scale", "tcp"):
            raise SystemExit("unknown experiment '%s' in config.yaml" % name)
        experiments.append(name)
    return experiments


def apply_bench_config(args, bench_cfg):
    bench_cfg = bench_cfg or {}
    if not isinstance(bench_cfg, dict):
        raise SystemExit("config.yaml bench must be a mapping of parameter names")

    defaults = {
        "duration": 10.0,
        "workers": 32,
        "conns": 16,
        "pipeline": 16,
        "warmup": 1.0,
        "keys": 1000,
        "val_size": 32,
        "batch_keys": 1,
        "dist": "zipf",
        "timeout_ms": 50,
    }
    aliases = {
        "threads": "workers",
        "val-size": "val_size",
        "batch-keys": "batch_keys",
        "timeout-ms": "timeout_ms",
    }
    normalized = {}
    for key, value in bench_cfg.items():
        normalized[aliases.get(key, key)] = value

    for key, fallback in defaults.items():
        if getattr(args, key) is None:
            setattr(args, key, normalized.get(key, fallback))

    experiments = [args.exp] if args.exp else parse_exp_list(normalized.get("exp"))
    if not experiments:
        experiments = ["rw"]
    if args.systems is None and normalized.get("systems") is not None:
        args.systems = normalized.get("systems")
    return experiments


def save_results(project_cfg, exp, args, records):
    os.makedirs(RESULTS_DIR, exist_ok=True)
    payload = {}
    if os.path.isfile(RESULTS_PATH):
        try:
            with open(RESULTS_PATH) as f:
                payload = json.load(f) or {}
        except Exception:
            payload = {}
    payload["project"] = project_cfg.get("project")
    payload["venue"] = project_cfg.get("venue")
    payload["paper"] = project_cfg.get("paper")
    payload["updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    runs = payload.get("runs") or {}
    slim_records = []
    for rec in records:
        slim_records.append({
            "system": rec["system"],
            "set_ratio": rec["set_ratio"],
            "rps": rec["rps"],
            "requests": rec["requests"],
            "gets": rec["gets"],
            "sets": rec["sets"],
            "errors": rec["errors"],
            "timeouts": rec["timeouts"],
            "lat_avg_us": rec["lat_avg_us"],
            "lat_p50_us": rec["lat_p50_us"],
            "lat_p95_us": rec["lat_p95_us"],
            "lat_p99_us": rec["lat_p99_us"],
            "lat_p999_us": rec["lat_p999_us"],
        })
    runs[exp] = {
        "duration": args.duration,
        "workers": args.workers,
        "conns": args.conns,
        "pipeline": args.pipeline,
        "keys": args.keys,
        "val_size": args.val_size,
        "batch_keys": args.batch_keys,
        "proto": client_proto(args),
        "systems": list(args.systems),
        "records": slim_records,
    }
    payload["runs"] = runs
    with open(RESULTS_PATH, "w") as f:
        json.dump(payload, f, indent=2)
        f.write("\n")
    print("[bench] wrote %s (%s)" % (RESULTS_PATH, exp))


def run(cmd, check=True, capture=True):
    r = subprocess.run(
        cmd,
        shell=isinstance(cmd, str),
        universal_newlines=True,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.STDOUT if capture else None,
    )
    if check and r.returncode != 0:
        raise RuntimeError("Command failed (%s): %s\n%s" % (r.returncode, cmd, r.stdout or ""))
    return r


def pid_alive(pid):
    if not pid:
        return False
    try:
        os.kill(int(pid), 0)
        return True
    except OSError:
        return False


def load_state():
    if os.path.exists(STATE_FILE):
        try:
            with open(STATE_FILE) as f:
                return json.load(f)
        except Exception:
            pass
    return {}


def save_state(state):
    with open(STATE_FILE, "w") as f:
        json.dump(state, f, indent=2)


def get_ifindex(iface):
    path = "/sys/class/net/%s/ifindex" % iface
    if not os.path.exists(path):
        raise RuntimeError("Interface '%s' does not exist" % iface)
    with open(path) as f:
        return int(f.read().strip())


def parse_cpu_list(spec):
    cpus = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            cpus.extend(range(int(a), int(b) + 1))
        else:
            cpus.append(int(part))
    return cpus


def get_nic_queue_count(iface):
    qdir = "/sys/class/net/%s/queues" % iface
    if not os.path.isdir(qdir):
        return 0
    return len([d for d in os.listdir(qdir) if d.startswith("rx-")])


def get_nic_numa_node(iface):
    for cand in (
        "/sys/class/net/%s/device/numa_node" % iface,
        "/sys/class/net/%s/device/../numa_node" % iface,
    ):
        if os.path.isfile(cand):
            try:
                n = int(open(cand).read().strip())
                if n >= 0:
                    return n
            except (OSError, ValueError):
                pass
    return 0


def get_numa_cpus(node):
    path = "/sys/devices/system/node/node%d/cpulist" % node
    if os.path.isfile(path):
        return parse_cpu_list(open(path).read().strip())
    return list(range(os.cpu_count() or 1))


def get_cpu_core_key(cpu):
    topo = "/sys/devices/system/cpu/cpu%d/topology" % cpu
    try:
        pkg = int(open(os.path.join(topo, "physical_package_id")).read().strip())
        core = int(open(os.path.join(topo, "core_id")).read().strip())
        return (pkg, core)
    except (OSError, ValueError):
        return (0, cpu)


def pick_two_cpus(iface):
    numa_cpus = get_numa_cpus(get_nic_numa_node(iface))
    primary = []
    seen = set()
    for c in sorted(set(numa_cpus)):
        key = get_cpu_core_key(c)
        if key not in seen:
            seen.add(key)
            primary.append(c)
    pool = primary or numa_cpus or [0]
    irq_cpu = pool[0]
    mc_cpu = pool[1] if len(pool) > 1 else pool[0]
    return irq_cpu, mc_cpu


def nic_bus_info(iface):
    r = run("ethtool -i %s" % iface, check=False)
    for line in (r.stdout or "").splitlines():
        if line.startswith("bus-info:"):
            return line.split(":", 1)[1].strip()
    return ""


def iter_nic_irqs(iface):
    bus = nic_bus_info(iface)
    virtio = os.path.basename(os.path.realpath("/sys/class/net/%s/device" % iface))
    with open("/proc/interrupts") as f:
        for line in f:
            parts = line.split()
            if not parts or not parts[0].endswith(":"):
                continue
            irq = parts[0][:-1]
            if not irq.isdigit():
                continue
            label = parts[-1]
            if "config" in label:
                continue
            if bus and bus in line:
                yield irq
            elif virtio and label.startswith(virtio + "-"):
                yield irq
            elif iface in label:
                yield irq


def snapshot_nic(state, iface):
    if state.get("orig_iface") == iface and state.get("orig_queues"):
        return
    snap = {}
    for irq in iter_nic_irqs(iface):
        try:
            snap[irq] = open("/proc/irq/%s/smp_affinity_list" % irq).read().strip()
        except OSError:
            pass
    state["orig_iface"] = iface
    state["orig_queues"] = get_nic_queue_count(iface)
    state["orig_irq_affinity"] = snap
    save_state(state)


def set_nic_queues(iface, queues):
    r = run("ethtool -L %s combined %d" % (iface, queues), check=False)
    if r.returncode == 0:
        print("[server] %s combined queues = %d" % (iface, queues))
    elif "no change" in (r.stdout or "").lower() or "unchanged" in (r.stdout or "").lower():
        print("[server] %s combined queues already = %d" % (iface, queues))
    else:
        print("[server] Note: ethtool -L %s combined %d skipped (%s)" % (iface, queues, (r.stdout or "").strip()))


def pin_nic_irq(iface, cpu):
    pinned = 0
    for irq in iter_nic_irqs(iface):
        try:
            with open("/proc/irq/%s/smp_affinity_list" % irq, "w") as af:
                af.write(str(cpu))
            pinned += 1
        except OSError:
            pass
    if pinned:
        print("[server] Pinned %d IRQs of %s -> CPU %d" % (pinned, iface, cpu))


def restore_nic(state):
    iface = state.get("orig_iface")
    queues = state.get("orig_queues")
    snap = state.get("orig_irq_affinity") or {}
    if iface and queues:
        print("[server] Restoring %s combined queues -> %s" % (iface, queues))
        set_nic_queues(iface, int(queues))
    restored = 0
    for irq, aff in snap.items():
        try:
            with open("/proc/irq/%s/smp_affinity_list" % irq, "w") as af:
                af.write(str(aff))
            restored += 1
        except OSError:
            pass
    if restored:
        print("[server] Restored %d NIC IRQ affinities." % restored)
    state["orig_iface"] = None
    state["orig_queues"] = None
    state["orig_irq_affinity"] = None


def ensure_bpffs():
    if not os.path.ismount("/sys/fs/bpf"):
        os.makedirs("/sys/fs/bpf", exist_ok=True)
        run("mount -t bpf bpffs /sys/fs/bpf", check=False)


def detach_tc(iface):
    if not iface or not os.path.exists("/sys/class/net/%s" % iface):
        return
    run("tc filter del dev %s egress" % iface, check=False)
    run("tc qdisc del dev %s clsact" % iface, check=False)


def attach_tc(iface, pin_path=BMC_PIN_PATH):
    run("tc qdisc replace dev %s clsact" % iface)
    run("tc filter replace dev %s egress bpf da object-pinned %s" % (iface, pin_path))


def lsmod_has(mod_name):
    try:
        with open("/proc/modules") as f:
            for line in f:
                if line.split(" ", 1)[0] == mod_name:
                    return True
    except OSError:
        pass
    return False


def bmc_off(state):
    bmc_pid = state.get("bmc_pid")
    iface = state.get("iface") or SERVER_NIC
    if bmc_pid and pid_alive(bmc_pid):
        print("[server] Stopping BMC (pid=%s) ..." % bmc_pid)
        os.kill(int(bmc_pid), signal.SIGINT)
        for _ in range(50):
            if not pid_alive(bmc_pid):
                break
            time.sleep(0.1)
        if pid_alive(bmc_pid):
            os.kill(int(bmc_pid), signal.SIGKILL)
    detach_tc(iface)
    for pin_path in (BMC_PIN_PATH, KFUNC_PIN_PATH, KFLEX_PIN_PATH):
        if os.path.exists(pin_path):
            os.unlink(pin_path)
    if lsmod_has("bmc_kfunc"):
        print("[server] Unloading bmc_kfunc.ko ...")
        for _ in range(20):
            r = run("rmmod bmc_kfunc", check=False)
            if r.returncode == 0 or not lsmod_has("bmc_kfunc"):
                break
            time.sleep(0.1)
        if lsmod_has("bmc_kfunc"):
            raise RuntimeError("Failed to unload bmc_kfunc.ko")
    aegean_off(clear_cache=True)
    state["bmc_pid"] = None
    state["bmc_enabled"] = False
    state["bmc_mode"] = "off"
    save_state(state)


def aegean_off(clear_cache=False, unload_core=False):
    for mod_name in ("ext_bmc_tcp", "ext_bmc"):
        if not lsmod_has(mod_name):
            continue
        if clear_cache:
            param = "/sys/module/%s/parameters/clear_on_exit" % mod_name
            if os.path.exists(param):
                try:
                    with open(param, "w") as f:
                        f.write("1")
                except OSError:
                    pass
        print("[server] Unloading %s.ko ..." % mod_name)
        run("rmmod %s" % mod_name)
    if unload_core and lsmod_has("aegean_net"):
        print("[server] Unloading aegean_net.ko ...")
        run("rmmod aegean_net")
    if unload_core and lsmod_has("aegean"):
        print("[server] Unloading aegean.ko ...")
        run("rmmod aegean")


def aegean_on(state, tcp=False):
    bmc_off(state)
    ko = AEGEAN_TCP_KO if tcp else AEGEAN_UDP_KO
    mod = "ext_bmc_tcp" if tcp else "ext_bmc"
    if not os.path.exists(AEGEAN_KO):
        raise RuntimeError("aegean.ko not found: %s (run make -C ../../aegean core)" % AEGEAN_KO)
    if not os.path.exists(AEGEAN_NET_KO):
        raise RuntimeError("aegean_net.ko not found: %s (run make -C ../../aegean core)" % AEGEAN_NET_KO)
    if not os.path.exists(ko):
        raise RuntimeError("%s not found: %s (run ./compile.sh aegean)" % (mod, ko))
    if not lsmod_has("aegean"):
        print("[server] Loading %s ..." % AEGEAN_KO)
        run("insmod %s" % AEGEAN_KO)
    if not lsmod_has("aegean_net"):
        print("[server] Loading %s ..." % AEGEAN_NET_KO)
        run("insmod %s" % AEGEAN_NET_KO)
    print("[server] Loading %s (port=%d) ..." % (ko, MC_PORT))
    run("insmod %s port=%d" % (ko, MC_PORT))
    state["bmc_pid"] = None
    state["bmc_enabled"] = True
    state["bmc_mode"] = "aegean-tcp" if tcp else "aegean"
    save_state(state)
    print("[server] %s is ON (port=%d)" % (SYS_LABELS[state["bmc_mode"]], MC_PORT))


def bmc_on(state, iface):
    bmc_off(state)
    if not os.path.exists(BMC_BIN):
        raise RuntimeError("BMC binary not found: %s (run ./compile.sh)" % BMC_BIN)
    ensure_bpffs()
    ifidx = get_ifindex(iface)
    print("[server] Loading BMC on %s (ifindex=%d) ..." % (iface, ifidx))
    log_f = open(BMC_LOG_PATH, "w")
    proc = subprocess.Popen([BMC_BIN, str(ifidx)], stdout=log_f, stderr=subprocess.STDOUT)
    for _ in range(150):
        if proc.poll() is not None:
            log_f.close()
            raise RuntimeError("BMC loader exited early:\n%s" % open(BMC_LOG_PATH).read())
        if os.path.exists(BMC_PIN_PATH):
            break
        time.sleep(0.1)
    else:
        proc.terminate()
        log_f.close()
        raise RuntimeError("Timed out waiting for %s; see %s" % (BMC_PIN_PATH, BMC_LOG_PATH))
    attach_tc(iface, BMC_PIN_PATH)
    state["bmc_pid"] = proc.pid
    state["bmc_enabled"] = True
    state["bmc_mode"] = "bmc"
    state["iface"] = iface
    save_state(state)
    time.sleep(0.1)
    with open(BMC_LOG_PATH) as f:
        for line in f:
            print("  " + line.rstrip())
    print("[server] BMC is ON (pid=%d)" % proc.pid)


def kflex_on(state, iface):
    bmc_off(state)
    if not os.path.exists(KFLEX_USER_BIN):
        raise RuntimeError("bmc_arena_user not found: %s (run ./compile.sh kflex)" % KFLEX_USER_BIN)

    ensure_bpffs()
    if os.path.exists(KFLEX_PIN_PATH):
        os.unlink(KFLEX_PIN_PATH)

    ifidx = get_ifindex(iface)
    print("[server] Loading eBPF+arena KFlex on %s (ifindex=%d) ..." % (iface, ifidx))
    log_f = open(KFLEX_LOG_PATH, "w")
    proc = subprocess.Popen([KFLEX_USER_BIN, str(ifidx)], stdout=log_f, stderr=subprocess.STDOUT)
    for _ in range(100):
        if proc.poll() is not None:
            log_f.close()
            raise RuntimeError("bmc_arena_user exited early:\n%s" % open(KFLEX_LOG_PATH).read())
        if os.path.exists(KFLEX_PIN_PATH):
            break
        time.sleep(0.1)
    else:
        proc.terminate()
        log_f.close()
        raise RuntimeError("Timed out waiting for %s; see %s" % (KFLEX_PIN_PATH, KFLEX_LOG_PATH))

    attach_tc(iface, KFLEX_PIN_PATH)
    state["bmc_pid"] = proc.pid
    state["bmc_enabled"] = True
    state["bmc_mode"] = "kflex"
    state["iface"] = iface
    save_state(state)
    time.sleep(0.1)
    with open(KFLEX_LOG_PATH) as f:
        for line in f:
            print("  " + line.rstrip())
    print("[server] eBPF+arena KFlex is ON (pid=%d)" % proc.pid)


def kfunc_on(state, iface):
    bmc_off(state)
    if not os.path.exists(KFUNC_KO):
        raise RuntimeError("bmc_kfunc.ko not found: %s (run ./compile.sh kfunc)" % KFUNC_KO)
    if not os.path.exists(KFUNC_USER_BIN):
        raise RuntimeError("bmc_kfunc_user not found: %s (run ./compile.sh kfunc)" % KFUNC_USER_BIN)

    print("[server] Loading %s (port=%d) ..." % (KFUNC_KO, MC_PORT))
    run("insmod %s port=%d" % (KFUNC_KO, MC_PORT))

    ensure_bpffs()
    if os.path.exists(KFUNC_PIN_PATH):
        os.unlink(KFUNC_PIN_PATH)

    ifidx = get_ifindex(iface)
    print("[server] Loading eBPF+kfunc BMC on %s (ifindex=%d) ..." % (iface, ifidx))
    log_f = open(KFUNC_LOG_PATH, "w")
    proc = subprocess.Popen([KFUNC_USER_BIN, str(ifidx)], stdout=log_f, stderr=subprocess.STDOUT)
    for _ in range(100):
        if proc.poll() is not None:
            log_f.close()
            raise RuntimeError("bmc_kfunc_user exited early:\n%s" % open(KFUNC_LOG_PATH).read())
        if os.path.exists(KFUNC_PIN_PATH):
            break
        time.sleep(0.1)
    else:
        proc.terminate()
        log_f.close()
        raise RuntimeError("Timed out waiting for %s; see %s" % (KFUNC_PIN_PATH, KFUNC_LOG_PATH))

    attach_tc(iface, KFUNC_PIN_PATH)
    state["bmc_pid"] = proc.pid
    state["bmc_enabled"] = True
    state["bmc_mode"] = "kfunc"
    state["iface"] = iface
    save_state(state)
    time.sleep(0.1)
    with open(KFUNC_LOG_PATH) as f:
        for line in f:
            print("  " + line.rstrip())
    print("[server] eBPF+kfunc BMC is ON (pid=%d)" % proc.pid)


def start_memcached(state, listen, irq_cpu, mc_cpu):
    mc_pid = state.get("mc_pid")
    if mc_pid and pid_alive(mc_pid):
        os.kill(int(mc_pid), signal.SIGTERM)
        for _ in range(30):
            if not pid_alive(mc_pid):
                break
            time.sleep(0.1)
        if pid_alive(mc_pid):
            os.kill(int(mc_pid), signal.SIGKILL)

    if not os.path.exists(MEMCACHED_BIN):
        raise RuntimeError("memcached not found: %s (run ./compile.sh)" % MEMCACHED_BIN)

    cmd = [
        "taskset", "-c", str(mc_cpu),
        MEMCACHED_BIN,
        "-u", "root",
        "-l", listen,
        "-p", str(MC_PORT),
        "-U", str(MC_PORT),
        "-t", str(MC_THREADS),
        "-m", str(MC_MEMORY_MB),
        "-c", str(MC_CONNS),
    ]
    print("[server] Starting memcached: %s" % " ".join(cmd))
    log_f = open(MC_LOG_PATH, "w")
    proc = subprocess.Popen(cmd, stdout=log_f, stderr=subprocess.STDOUT)
    time.sleep(0.3)
    if proc.poll() is not None:
        log_f.close()
        raise RuntimeError("memcached failed to start:\n%s" % open(MC_LOG_PATH).read())
    try:
        os.sched_setaffinity(proc.pid, {mc_cpu})
    except OSError:
        pass
    state["mc_pid"] = proc.pid
    state["listen"] = listen
    state["mc_cpu"] = mc_cpu
    state["irq_cpu"] = irq_cpu
    save_state(state)
    print("[server] memcached running (pid=%d, %s:%d, cpu=%d)" % (proc.pid, listen, MC_PORT, mc_cpu))


def cmd_start(listen, iface):
    state = load_state()
    bmc_off(state)
    snapshot_nic(state, iface)
    set_nic_queues(iface, MC_THREADS)
    irq_cpu, mc_cpu = pick_two_cpus(iface)
    pin_nic_irq(iface, irq_cpu)
    state["iface"] = iface
    save_state(state)
    start_memcached(state, listen, irq_cpu, mc_cpu)


def cmd_bmc(action, iface):
    state = load_state()
    iface = iface or state.get("iface") or SERVER_NIC
    if action == "off":
        bmc_off(state)
        print("[server] BMC is OFF")
    elif action == "kfunc":
        kfunc_on(state, iface)
    elif action == "kflex":
        kflex_on(state, iface)
    elif action == "aegean":
        aegean_on(state, tcp=False)
    elif action == "aegean-tcp":
        aegean_on(state, tcp=True)
    else:
        bmc_on(state, iface)


def cmd_stats():
    state = load_state()
    if lsmod_has("ext_bmc_tcp") and os.path.exists(AEGEAN_TCP_STATS_PATH):
        print(open(AEGEAN_TCP_STATS_PATH).read().rstrip())
        return
    if lsmod_has("ext_bmc") and os.path.exists(AEGEAN_UDP_STATS_PATH):
        print(open(AEGEAN_UDP_STATS_PATH).read().rstrip())
        return
    if lsmod_has("bmc_kfunc") and os.path.exists(KFUNC_STATS_PATH):
        print(open(KFUNC_STATS_PATH).read().rstrip())
        return
    if os.path.exists(KFLEX_PIN_PATH):
        r = run("bpftool map dump name stats", check=False)
        if r.returncode == 0 and r.stdout:
            try:
                dumped = json.loads(r.stdout)
            except Exception:
                print(r.stdout.rstrip())
                return
            names = ["get_recv_count", "set_recv_count", "hit_count", "miss_count",
                     "set_offload_count", "update_count", "invalidation_count"]
            print("STAT name value")
            for ent in dumped:
                idx = int(ent.get("key", 0))
                total = 0
                for cpu in ent.get("values") or []:
                    total += int(cpu.get("value") or 0)
                label = names[idx] if idx < len(names) else "stat_%d" % idx
                print("STAT %s %d" % (label, total))
            return
    bmc_pid = state.get("bmc_pid")
    if bmc_pid and pid_alive(bmc_pid):
        os.kill(int(bmc_pid), signal.SIGUSR1)
        time.sleep(0.15)
    if os.path.exists(BMC_STATS_PATH):
        print(open(BMC_STATS_PATH).read().rstrip())
    else:
        print("[server] No BMC stats available.")


def cmd_stop():
    state = load_state()
    bmc_off(state)
    aegean_off(clear_cache=False, unload_core=True)
    mc_pid = state.get("mc_pid")
    if mc_pid and pid_alive(mc_pid):
        print("[server] Stopping memcached (pid=%s) ..." % mc_pid)
        os.kill(int(mc_pid), signal.SIGTERM)
        for _ in range(30):
            if not pid_alive(mc_pid):
                break
            time.sleep(0.1)
        if pid_alive(mc_pid):
            os.kill(int(mc_pid), signal.SIGKILL)
    state["mc_pid"] = None
    restore_nic(state)
    save_state(state)
    print("[server] Stopped.")


def sudo_ctl(args_list):
    cmd = ["sudo", sys.executable, os.path.abspath(__file__), "--ctl"] + args_list
    r = run(cmd)
    if r.stdout:
        sys.stdout.write(r.stdout)
        sys.stdout.flush()
    return r.stdout or ""


def ssh_base(args):
    cmd = [
        "ssh",
        "-p", str(args.client_port),
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", "ConnectTimeout=8",
    ]
    if args.ssh_key:
        cmd += ["-i", args.ssh_key]
    cmd.append("%s@%s" % (args.client_user, args.client))
    return cmd


def client_proto(args):
    if getattr(args, "proto", None):
        return args.proto
    if args.exp == "tcp":
        return "tcp"
    if args.exp == "rw":
        return "mixed"
    return "udp"


def run_client_once(args, set_ratio):
    src_hash = hashlib.sha256(C_BENCH_SRC.encode()).hexdigest()[:12]
    bin_path = "/tmp/bmc_bench_%s" % src_hash
    proto = client_proto(args)
    bench_args = [
        "--server", args.server,
        "--port", str(MC_PORT),
        "--proto", proto,
        "--set-ratio", str(set_ratio),
        "--dist", args.dist,
        "--keys", str(args.keys),
        "--val-size", str(args.val_size),
        "--batch-keys", str(args.batch_keys),
        "--workers", str(args.workers),
        "--conns", str(args.conns),
        "--pipeline", str(args.pipeline),
        "--warmup", str(args.warmup),
        "--duration", str(args.duration),
        "--timeout-ms", str(args.timeout_ms),
        "--json",
    ]
    quoted = " ".join(shlex.quote(a) for a in bench_args)
    remote = (
        "set -e; "
        "if [ ! -x {bin} ]; then "
        "  cat > {bin}.c; "
        "  gcc -O3 -pthread -Wall {bin}.c -lm -o {bin}; "
        "  rm -f {bin}.c; "
        "else cat >/dev/null; fi; "
        "exec {bin} {args}"
    ).format(bin=bin_path, args=quoted)

    print("[client] SSH -> %s@%s:%s nic=%s targeting %s:%d" % (
        args.client_user, args.client, args.client_port, CLIENT_NIC, args.server, MC_PORT))
    proc = subprocess.Popen(
        ssh_base(args) + [remote],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        universal_newlines=True,
    )
    out, _ = proc.communicate(input=C_BENCH_SRC)
    json_line = None
    for line in (out or "").splitlines():
        if line.startswith("JSON_RESULT:"):
            json_line = line[len("JSON_RESULT:"):]
        else:
            print(line)
    if proc.returncode != 0 or not json_line:
        raise RuntimeError("client benchmark failed (rc=%s)\n%s" % (proc.returncode, out))
    return json.loads(json_line)


def build_plan(exp, systems):
    points = []
    if exp == "scale" or exp == "tcp":
        points.append((0.0,))
    elif exp == "rw":
        for sr in (0.0, 0.1, 0.5, 0.9):
            points.append((sr,))
    else:
        raise ValueError("unknown experiment %s" % exp)
    plan = []
    for sys_name in systems:
        for (sr,) in points:
            plan.append((sys_name, sr))
    return plan


def format_markdown(records, args):
    lines = []
    lines.append("# BMC Benchmark Results (`%s`)" % args.exp)
    lines.append("")
    lines.append(
        "- **Server**: `%s:%d` (`%s`, 1 core) | **Client**: `%s` (`%s`, proto=%s, workers=%d, conns=%d, pipeline=%d, duration=%.1fs)"
        % (args.server, MC_PORT, SERVER_NIC, args.client, CLIENT_NIC,
           client_proto(args), args.workers, args.conns, args.pipeline, args.duration)
    )
    lines.append("")
    by_key = {(round(r["set_ratio"], 4), r["system"]): r for r in records}

    if args.exp in ("scale", "tcp"):
        title = "Single-Core Pipelined TCP GET" if args.exp == "tcp" else "Single-Core Pure GET"
        lines.append("## %s" % title)
        lines.append("")
        lines.append("| System | Throughput (MOPS) | P50 (us) | P99 (us) |")
        lines.append("| :--- | :---: | :---: | :---: |")
        vanilla = by_key.get((0.0, "vanilla"))
        for sys_name in args.systems:
            rec = by_key.get((0.0, sys_name))
            if not rec:
                continue
            lines.append("| %s | %.3f | %.1f | %.1f |" % (
                SYS_LABELS[sys_name], rec["rps"] / 1e6, rec["lat_p50_us"], rec["lat_p99_us"]))
        if vanilla and vanilla["rps"] > 0:
            lines.append("")
            for sys_name in args.systems:
                rec = by_key.get((0.0, sys_name))
                if sys_name == "vanilla" or not rec:
                    continue
                lines.append("%s / Vanilla = **%.2fx**" % (
                    SYS_LABELS[sys_name], rec["rps"] / vanilla["rps"]))
        lines.append("")
    else:
        proto = client_proto(args)
        if proto == "udp":
            lines.append("## Read/Write Ratio Sweep (1 core, pure UDP GET/SET)")
        else:
            lines.append("## Read/Write Ratio Sweep (1 core, UDP GET + TCP SET)")
        lines.append("")
        header = ["GET:SET"] + ["%s (MOPS)" % SYS_LABELS[s] for s in args.systems]
        lines.append("| " + " | ".join(header) + " |")
        lines.append("| " + " | ".join([":---:"] * len(header)) + " |")
        for sr in (0.0, 0.1, 0.5, 0.9):
            g_pct = int(round((1.0 - sr) * 100))
            s_pct = int(round(sr * 100))
            row = ["%d:%d" % (g_pct, s_pct)]
            for sys_name in args.systems:
                rec = by_key.get((sr, sys_name))
                row.append("%.3f" % (rec["rps"] / 1e6) if rec else "-")
            lines.append("| " + " | ".join(row) + " |")
        lines.append("")

    lines.append("## Detailed Metrics")
    lines.append("")
    lines.append("| System | SET Ratio | Throughput (MOPS) | Gets | Sets | P50 (us) | P99 (us) | Timeouts |")
    lines.append("| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |")
    for r in records:
        lines.append("| %s | %.2f | %.3f | %s | %s | %.1f | %.1f | %s |" % (
            SYS_LABELS[r["system"]], r["set_ratio"], r["rps"] / 1e6,
            r["gets"], r["sets"], r["lat_p50_us"], r["lat_p99_us"], r["timeouts"]))
    lines.append("")
    return "\n".join(lines)


def parse_ctl(argv):
    p = argparse.ArgumentParser(prog="bench.py --ctl")
    p.add_argument("action", choices=["start", "bmc", "stats", "stop"])
    p.add_argument("mode", nargs="?", default=None)
    p.add_argument("--listen", default=None)
    p.add_argument("--iface", default=SERVER_NIC)
    return p.parse_args(argv)


def main():
    if len(sys.argv) >= 2 and sys.argv[1] == "--ctl":
        if os.geteuid() != 0:
            os.execvp("sudo", ["sudo", sys.executable] + sys.argv)
        ctl = parse_ctl(sys.argv[2:])
        if ctl.action == "start":
            cmd_start(ctl.listen, ctl.iface)
        elif ctl.action == "bmc":
            cmd_bmc(ctl.mode or "off", ctl.iface)
        elif ctl.action == "stats":
            cmd_stats()
        elif ctl.action == "stop":
            cmd_stop()
        return

    cfg = load_config()
    project_cfg = load_project_config()
    p = argparse.ArgumentParser(description="Vanilla vs BMC single-core benchmark")
    p.add_argument("--exp", choices=["rw", "scale", "tcp"], default=None,
                   help="rw: 1-core SET ratio sweep (UDP GET + TCP SET); scale: 1-core pure UDP GET; tcp: 1-core pipelined TCP GET")
    p.add_argument("--proto", choices=["udp", "mixed", "tcp"], default=None,
                   help="Client protocol (default: mixed for rw, tcp for tcp, udp for scale)")
    p.add_argument("--server", default=cfg.get("server_ip"), help="Server IP (default: config.yaml)")
    p.add_argument("--client", default=cfg.get("client_ip"), help="Client IP (default: config.yaml)")
    p.add_argument("--client-port", type=int, default=int(cfg.get("client_port") or 36000))
    p.add_argument("--client-user", default=getpass.getuser())
    p.add_argument("--ssh-key", default=None)
    p.add_argument("--workers", type=int, default=None)
    p.add_argument("--conns", type=int, default=None)
    p.add_argument("--pipeline", type=int, default=None)
    p.add_argument("--warmup", type=float, default=None)
    p.add_argument("--duration", type=float, default=None)
    p.add_argument("--keys", type=int, default=None)
    p.add_argument("--val-size", type=int, default=None)
    p.add_argument("--batch-keys", type=int, default=None,
                   help="Keys per UDP Multi-GET (1-30; default: 1)")
    p.add_argument("--dist", choices=["zipf", "uniform"], default=None)
    p.add_argument("--timeout-ms", type=int, default=None)
    p.add_argument("--systems", default=None,
                   help="Comma-separated systems: vanilla,bmc,kfunc,kflex,aegean,aegean-tcp")
    p.add_argument("--no-stop", action="store_true")
    args = p.parse_args()
    experiments = apply_bench_config(args, project_cfg.get("bench"))
    systems_override = args.systems

    if not args.server or not args.client:
        raise SystemExit("server/client IP missing; set config.yaml or pass --server/--client")

    if os.geteuid() == 0:
        print("[bench] Note: running as root; SSH to client may need --client-user.")

    for exp in experiments:
        args.exp = exp
        if systems_override:
            args.systems = systems_override
        else:
            args.systems = "vanilla,aegean-tcp" if exp == "tcp" else "vanilla,bmc,kfunc,aegean"
        if isinstance(args.systems, str):
            args.systems = [s.strip() for s in args.systems.split(",") if s.strip()]
        for s in args.systems:
            if s not in SYSTEMS:
                raise SystemExit("unknown system '%s' (expected %s)" % (s, ",".join(SYSTEMS)))

        plan = build_plan(args.exp, args.systems)
        print("[bench] exp=%s proto=%s server=%s:%d nic=%s client=%s nic=%s runs=%d duration=%.1fs" % (
            args.exp, client_proto(args), args.server, MC_PORT, SERVER_NIC, args.client, CLIENT_NIC,
            len(plan), args.duration))

        records = []
        started = False
        cur_sys = None
        try:
            sudo_ctl(["start", "--listen", args.server, "--iface", SERVER_NIC])
            started = True
            cur_sys = "vanilla"
            for idx, (sys_name, set_ratio) in enumerate(plan, 1):
                if sys_name != cur_sys or sys_name in ("bmc", "kfunc", "kflex", "aegean", "aegean-tcp"):
                    sudo_ctl(["bmc", SYS_TO_BMC_MODE[sys_name], "--iface", SERVER_NIC])
                    cur_sys = sys_name
                    time.sleep(0.3)
                res = run_client_once(args, set_ratio)
                stats = sudo_ctl(["stats"]) if sys_name in ("bmc", "kfunc", "kflex", "aegean", "aegean-tcp") else ""
                rec = {
                    "system": sys_name,
                    "set_ratio": set_ratio,
                    "rps": res["rps"],
                    "requests": res["requests"],
                    "gets": res["gets"],
                    "sets": res["sets"],
                    "errors": res["errors"],
                    "timeouts": res["timeouts"],
                    "lat_avg_us": res["lat_avg_us"],
                    "lat_p50_us": res["lat_p50_us"],
                    "lat_p95_us": res["lat_p95_us"],
                    "lat_p99_us": res["lat_p99_us"],
                    "lat_p999_us": res["lat_p999_us"],
                    "server_stats": stats,
                }
                records.append(rec)
                print("[%d/%d] sys=%-7s set=%.2f -> %.3f MOPS  p50=%.1fus  p99=%.1fus  to=%s" % (
                    idx, len(plan), sys_name, set_ratio, rec["rps"] / 1e6,
                    rec["lat_p50_us"], rec["lat_p99_us"], rec["timeouts"]))
                sys.stdout.flush()
        finally:
            if started and not args.no_stop:
                print("\n[bench] Stopping server ...")
                try:
                    sudo_ctl(["stop"])
                except Exception as e:
                    print("[bench] stop failed: %s" % e)

        if records:
            save_results(project_cfg, args.exp, args, records)
            print("\n" + format_markdown(records, args))


if __name__ == "__main__":
    main()
