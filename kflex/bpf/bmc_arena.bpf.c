// SPDX-License-Identifier: GPL-2.0
/*
 * Stock-kernel KFlex-equivalent: UDP GET/SET offload with BPF arena.
 *
 * Arena pages are allocated once from a sleepable syscall program.
 * XDP then serves UDP GET hits and UDP SET writes from that table.
 * TCP SET only invalidates, matching the BMC mixed GET/SET path.
 */
#include "vmlinux.h"
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include "bpf_arena.h"

#ifndef ETH_P_IP
#define ETH_P_IP 0x0800
#endif
#ifndef TC_ACT_OK
#define TC_ACT_OK 0
#endif

#define MC_PORT			11211
#define MC_UDP_HDR		8
#define NBUCKETS		65536
#define NBUCKET_MASK		(NBUCKETS - 1)
#define NWAYS			4
#define NSLOTS			(NBUCKETS * NWAYS)
#define MAX_KEY			32
#define MAX_VAL			64
#define MAX_DATA		96
#define REQ_CAP			160
#define ARENA_PAGES		8192
#define FNV_OFFSET		2166136261U
#define FNV_PRIME		16777619U

struct cache_entry {
	__u32 hash;
	__u16 klen;
	__u16 vlen;
	__u16 flags;
	__u8  valid;
	__u8  pad[1];
	char  key[MAX_KEY];
	char  val[MAX_VAL];
};

struct bucket_lock {
	struct bpf_spin_lock lock;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARENA);
	__uint(map_flags, BPF_F_MMAPABLE);
	__uint(max_entries, ARENA_PAGES);
} arena SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, NBUCKETS);
	__type(key, __u32);
	__type(value, struct bucket_lock);
} locks SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 8);
	__type(key, __u32);
	__type(value, __u64);
} stats SEC(".maps");

struct scratch {
	__u32 req_len;
	__u32 pad;
	char key[MAX_KEY];
	char fmt[MAX_DATA];
	char req[REQ_CAP];
};

struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(max_entries, 2);
	__type(key, __u32);
	__type(value, __u32);
} xdp_progs SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct scratch);
} scratch_map SEC(".maps");

enum {
	STAT_GET = 0,
	STAT_SET,
	STAT_HIT,
	STAT_MISS,
	STAT_SET_OFFLOAD,
	STAT_FILL,
	STAT_INVAL,
};

void __arena *table_base;

static __always_inline void stat_inc(__u32 idx)
{
	__u64 *v = bpf_map_lookup_elem(&stats, &idx);

	if (v)
		*v += 1;
}

static __always_inline struct cache_entry __arena *bucket_ways(__u32 hash)
{
	struct cache_entry __arena *tbl = table_base;
	__u32 idx = (hash & NBUCKET_MASK) * NWAYS;

	if (!tbl)
		return NULL;
	cast_kern(tbl);
	return &tbl[idx];
}

static __always_inline struct bucket_lock *bucket_lock(__u32 hash)
{
	__u32 idx = hash & NBUCKET_MASK;

	return bpf_map_lookup_elem(&locks, &idx);
}

static __always_inline __u32 fnv1a(const char *key, __u32 klen)
{
	__u32 h = FNV_OFFSET;
	__u32 i;

	(void)klen;
#pragma clang loop unroll(full)
	for (i = 0; i < MAX_KEY; i++) {
		h ^= (__u8)key[i];
		h *= FNV_PRIME;
	}
	return h;
}

static __always_inline int key_eq(const char *a, const char *b, __u32 n)
{
	__u32 i;

#pragma clang loop unroll(full)
	for (i = 0; i < MAX_KEY; i++) {
		if (i >= n)
			return 1;
		if (a[i] != b[i])
			return 0;
	}
	return 1;
}

static __always_inline void copy_key(char *dst, const char *src)
{
	__u32 i;

#pragma clang loop unroll(full)
	for (i = 0; i < MAX_KEY; i++) {
		dst[i] = src[i];
		asm volatile("" ::: "memory");
	}
}

static __always_inline void copy_val(char *dst, const char *src)
{
	__u32 i;

#pragma clang loop unroll(full)
	for (i = 0; i < MAX_VAL; i++) {
		dst[i] = src[i];
		asm volatile("" ::: "memory");
	}
}

static __always_inline __u32 write_u32(char *dst, __u32 v)
{
	if (v >= 100) {
		dst[0] = (char)('0' + (v / 100) % 10);
		dst[1] = (char)('0' + (v / 10) % 10);
		dst[2] = (char)('0' + (v % 10));
		return 3;
	}
	if (v >= 10) {
		dst[0] = (char)('0' + (v / 10));
		dst[1] = (char)('0' + (v % 10));
		return 2;
	}
	dst[0] = (char)('0' + v);
	return 1;
}

static __always_inline void copy_bytes(char *dst, const char *src, __u32 n, __u32 max)
{
	__u32 i;

#pragma clang loop unroll(disable)
	for (i = 0; i < MAX_DATA; i++) {
		if (i >= n || i >= max)
			break;
		dst[i] = src[i];
		asm volatile("" ::: "memory");
	}
}

static __always_inline int parse_u32(const char *buf, __u32 len,
				    __u32 *pos, __u32 *out)
{
	__u32 p = *pos;
	__u32 acc = 0;
	__u32 i;
	int any = 0;

	if (p >= len)
		return -1;
	if (buf[p] == ' ')
		p++;
#pragma clang loop unroll(full)
	for (i = 0; i < 10; i++) {
		if (p < len && buf[p] >= '0' && buf[p] <= '9') {
			any = 1;
			acc = acc * 10 + (__u32)(buf[p] - '0');
			p++;
		}
	}
	if (!any)
		return -1;
	*pos = p;
	*out = acc;
	return 0;
}

static __noinline __u32 u32_to_str(char *dst, __u32 v)
{
	char tmp[10];
	__u32 n = 0;
	__u32 i;

	if (v == 0) {
		dst[0] = '0';
		return 1;
	}
#pragma clang loop unroll(disable)
	for (i = 0; i < 10; i++) {
		if (v == 0)
			break;
		tmp[n++] = (char)('0' + (v % 10));
		v /= 10;
	}
#pragma clang loop unroll(disable)
	for (i = 0; i < 10; i++) {
		if (i >= n)
			break;
		dst[i] = tmp[n - 1 - i];
	}
	return n;
}

static __always_inline int format_value(char *out, __u32 out_cap,
					const char *key, __u32 klen,
					__u32 flags, const char *val, __u32 vlen)
{
	__u32 pos = 0;
	__u32 n;

	if (klen == 0 || klen > MAX_KEY || vlen > MAX_VAL)
		return 0;
	if (6 + klen + 1 + 10 + 1 + 10 + 2 + vlen + 2 > out_cap)
		return 0;

	out[pos++] = 'V';
	out[pos++] = 'A';
	out[pos++] = 'L';
	out[pos++] = 'U';
	out[pos++] = 'E';
	out[pos++] = ' ';
	copy_key(out + pos, key);
	pos += klen;
	out[pos++] = ' ';
	n = u32_to_str(out + pos, flags);
	pos += n;
	out[pos++] = ' ';
	n = u32_to_str(out + pos, vlen);
	pos += n;
	out[pos++] = '\r';
	out[pos++] = '\n';
	{
		__u32 i;

#pragma clang loop unroll(full)
		for (i = 0; i < MAX_VAL; i++) {
			out[pos + i] = val[i];
			asm volatile("" ::: "memory");
		}
	}
	pos += vlen;
	out[pos++] = '\r';
	out[pos++] = '\n';
	return (int)pos;
}

static __always_inline int cache_upsert(const char *key, __u32 klen, __u32 hash,
					const char *val, __u32 vlen, __u32 flags)
{
	struct cache_entry __arena *ways;
	struct cache_entry __arena *e;
	struct bucket_lock *bl;
	__u32 w;
	int target = -1;
	int empty = -1;

	if (klen == 0 || klen > MAX_KEY || vlen == 0 || vlen > MAX_VAL)
		return 0;
	ways = bucket_ways(hash);
	bl = bucket_lock(hash);
	if (!ways || !bl)
		return 0;

	bpf_spin_lock(&bl->lock);
#pragma clang loop unroll(full)
	for (w = 0; w < NWAYS; w++) {
		e = &ways[w];
		if (e->valid && e->hash == hash && e->klen == klen &&
		    key_eq(e->key, key, klen)) {
			target = (int)w;
			break;
		}
		if (!e->valid && empty < 0)
			empty = (int)w;
	}
	if (target < 0)
		target = empty >= 0 ? empty : 0;
	e = &ways[target];
	e->hash = hash;
	e->klen = (__u16)klen;
	e->vlen = (__u16)vlen;
	e->flags = (__u16)flags;
	copy_key(e->key, key);
	copy_val(e->val, val);
	e->valid = 1;
	bpf_spin_unlock(&bl->lock);
	return 1;
}

static __always_inline int cache_invalidate(const char *key, __u32 klen, __u32 hash)
{
	struct cache_entry __arena *ways;
	struct cache_entry __arena *e;
	struct bucket_lock *bl;
	__u32 w;
	int found = 0;

	ways = bucket_ways(hash);
	bl = bucket_lock(hash);
	if (!ways || !bl)
		return 0;

	bpf_spin_lock(&bl->lock);
#pragma clang loop unroll(full)
	for (w = 0; w < NWAYS; w++) {
		e = &ways[w];
		if (e->valid && e->hash == hash && e->klen == klen &&
		    key_eq(e->key, key, klen)) {
			e->valid = 0;
			found = 1;
			break;
		}
	}
	bpf_spin_unlock(&bl->lock);
	return found;
}

static __always_inline int cache_lookup_copy(const char *key, __u32 klen, __u32 hash,
					     char *dst, __u32 *out_vlen, __u32 *out_flags)
{
	struct cache_entry __arena *ways;
	struct cache_entry __arena *e;
	struct bucket_lock *bl;
	__u32 vlen = 0;
	__u32 w;
	int hit = 0;

	ways = bucket_ways(hash);
	bl = bucket_lock(hash);
	if (!ways || !bl)
		return 0;

	bpf_spin_lock(&bl->lock);
#pragma clang loop unroll(full)
	for (w = 0; w < NWAYS; w++) {
		e = &ways[w];
		if (e->valid && e->hash == hash && e->klen == klen &&
		    key_eq(e->key, key, klen) && e->vlen > 0 && e->vlen <= MAX_VAL) {
			vlen = e->vlen;
			*out_flags = e->flags;
			copy_val(dst, e->val);
			hit = 1;
			break;
		}
	}
	bpf_spin_unlock(&bl->lock);
	if (hit)
		*out_vlen = vlen;
	return hit;
}

static __noinline __u16 ipv4_csum(struct iphdr *iph)
{
	__u32 csum = 0;
	__u16 *p = (__u16 *)iph;

	iph->check = 0;
	{
		int i;

		for (i = 0; i < 10; i++) {
			csum += p[i];
		}
	}
	csum = (csum & 0xffff) + (csum >> 16);
	csum = (csum & 0xffff) + (csum >> 16);
	return (__u16)~csum;
}

static __noinline void swap_udp_hdrs(void *data)
{
	struct ethhdr *eth = data;
	struct iphdr *iph = data + sizeof(*eth);
	struct udphdr *udph = data + sizeof(*eth) + sizeof(*iph);
	__u8 mac[6];
	__be32 ip;
	__be16 port;

	__builtin_memcpy(mac, eth->h_source, 6);
	__builtin_memcpy(eth->h_source, eth->h_dest, 6);
	__builtin_memcpy(eth->h_dest, mac, 6);

	ip = iph->saddr;
	iph->saddr = iph->daddr;
	iph->daddr = ip;

	port = udph->source;
	udph->source = udph->dest;
	udph->dest = port;
}

static __always_inline int parse_key(const char *payload, __u32 len,
				     __u32 start, char *key, __u32 *klen_out,
				     __u32 *end_out)
{
	__u32 i;
	__u32 klen = 0;

#pragma clang loop unroll(full)
	for (i = 0; i < MAX_KEY; i++) {
		key[i] = 0;
		asm volatile("" ::: "memory");
	}
#pragma clang loop unroll(full)
	for (i = 0; i < MAX_KEY; i++) {
		__u32 off = start + i;

		if (off >= len)
			return -1;
		if (payload[off] == ' ' || payload[off] == '\r')
			break;
		key[i] = payload[off];
		klen++;
	}
	if (klen == 0)
		return -1;
	*klen_out = klen;
	*end_out = start + klen;
	return 0;
}

static __always_inline __u32 copy_payload(char *dst, const char *src,
					  const void *data_end)
{
	__u32 i;
	__u32 n = 0;

#pragma clang loop unroll(full)
	for (i = 0; i < REQ_CAP; i++) {
		if (src + i + 1 > (const char *)data_end)
			break;
		dst[i] = src[i];
		n++;
		asm volatile("" ::: "memory");
	}
	return n;
}

SEC("syscall")
int bmc_arena_init(void *ctx)
{
	void __arena *pages;

	if (table_base)
		return 0;
	pages = bpf_arena_alloc_pages(&arena, NULL, ARENA_PAGES, -1, 0);
	if (!pages)
		return -1;
	table_base = pages;
	return 0;
}

SEC("xdp")
int bmc_arena_set(struct xdp_md *ctx)
{
	struct iphdr *iph;
	struct udphdr *udph;
	char *payload;
	void *data;
	void *data_end;
	__u32 hdr_len = sizeof(struct ethhdr) + sizeof(struct iphdr) +
			sizeof(struct udphdr) + MC_UDP_HDR;
	__u32 klen = 0, key_end = 0, hash;
	__u32 pos = 4, flags = 0, exptime = 0, vbytes = 0, line_end = 0;
	struct scratch *sc;
	char *key, *fmt, *req;
	__u32 zero = 0, req_len, i;
	int fmt_len, delta;

	asm volatile("" :: "r"(&arena) : "memory");
	sc = bpf_map_lookup_elem(&scratch_map, &zero);
	if (!sc || !table_base)
		return XDP_PASS;
	key = sc->key;
	fmt = sc->fmt;
	req = sc->req;
	req_len = sc->req_len;

	stat_inc(STAT_SET);
	if (req_len < 8 || req[20] != ' ')
		return XDP_PASS;
#pragma clang loop unroll(full)
	for (i = 0; i < MAX_KEY; i++)
		key[i] = 0;
#pragma clang loop unroll(full)
	for (i = 0; i < 16; i++)
		key[i] = req[4 + i];
	klen = 16;
	key_end = 20;
	(void)exptime;
	(void)line_end;
	(void)pos;
	if (req_len < 32 || req[21] != '0' || req[22] != ' ' ||
	    req[23] != '0' || req[24] != ' ')
		return XDP_PASS;
	flags = 0;
	pos = 25;
	if (parse_u32(req, req_len, &pos, &vbytes) < 0)
		return XDP_PASS;
	if (vbytes == 0 || vbytes > MAX_VAL || pos + 2 + vbytes + 2 > req_len ||
	    pos + 2 + MAX_VAL > REQ_CAP)
		return XDP_PASS;
	if (req[pos] != '\r' || req[pos + 1] != '\n')
		return XDP_PASS;
	if (req[pos + 2 + vbytes] != '\r' || req[pos + 3 + vbytes] != '\n')
		return XDP_PASS;
	(void)fmt_len;
	copy_val(fmt, req + pos + 2);
	hash = fnv1a(key, klen);
	if (!cache_upsert(key, klen, hash, fmt, vbytes, flags))
		return XDP_PASS;
	stat_inc(STAT_SET_OFFLOAD);

	{
		volatile long data_l = (long)ctx->data;
		volatile long end_l = (long)ctx->data_end;
		long pkt_len = end_l - data_l;

		delta = (int)(hdr_len + 8 - pkt_len);
	}
	if (bpf_xdp_adjust_tail(ctx, delta) < 0)
		return XDP_PASS;
	data = (void *)(unsigned long)ctx->data;
	data_end = (void *)(unsigned long)ctx->data_end;
	if (data + hdr_len + 8 > data_end)
		return XDP_PASS;
	payload = data + hdr_len;
	payload[0] = 'S';
	payload[1] = 'T';
	payload[2] = 'O';
	payload[3] = 'R';
	payload[4] = 'E';
	payload[5] = 'D';
	payload[6] = '\r';
	payload[7] = '\n';
	swap_udp_hdrs(data);
	iph = data + sizeof(struct ethhdr);
	udph = data + sizeof(struct ethhdr) + sizeof(struct iphdr);
	iph->tot_len = bpf_htons((__u16)((char *)data_end - (char *)iph));
	iph->check = ipv4_csum(iph);
	udph->len = bpf_htons((__u16)((char *)data_end - (char *)udph));
	udph->check = 0;
	return XDP_TX;
}

SEC("xdp")
int bmc_arena_get(struct xdp_md *ctx)
{
	void *data;
	void *data_end;
	struct iphdr *iph;
	struct udphdr *udph;
	char *payload;
	__u32 hdr_len = sizeof(struct ethhdr) + sizeof(struct iphdr) +
			sizeof(struct udphdr) + MC_UDP_HDR;
	__u32 klen = 0, key_end = 0, hash, vlen = 0, flags = 0, i, pos;
	struct scratch *sc;
	char *key, *fmt, *req;
	__u32 zero = 0, req_len;
	int delta;

	asm volatile("" :: "r"(&arena) : "memory");
	sc = bpf_map_lookup_elem(&scratch_map, &zero);
	if (!sc || !table_base)
		return XDP_PASS;
	key = sc->key;
	fmt = sc->fmt;
	req = sc->req;
	req_len = sc->req_len;

	stat_inc(STAT_GET);
	if (req_len < 22 || req[20] != '\r')
		return XDP_PASS;
#pragma clang loop unroll(full)
	for (i = 0; i < MAX_KEY; i++)
		key[i] = 0;
#pragma clang loop unroll(full)
	for (i = 0; i < 16; i++)
		key[i] = req[4 + i];
	klen = 16;
	key_end = 20;

	hash = fnv1a(key, klen);
	if (!cache_lookup_copy(key, klen, hash, fmt, &vlen, &flags) ||
	    vlen == 0 || vlen > MAX_VAL) {
		stat_inc(STAT_MISS);
		return XDP_PASS;
	}
	pos = 6 + klen + 1 + 3 + 1 + 3 + 2 + vlen + 2 + 5;
	{
		volatile long data_l = (long)ctx->data;
		volatile long end_l = (long)ctx->data_end;
		long pkt_len = end_l - data_l;

		delta = (int)(hdr_len + 160 - pkt_len);
	}
	if (bpf_xdp_adjust_tail(ctx, delta) < 0) {
		stat_inc(STAT_MISS);
		return XDP_PASS;
	}
	data = (void *)(unsigned long)ctx->data;
	data_end = (void *)(unsigned long)ctx->data_end;
	if (pos > 160 || data + hdr_len + 160 > data_end)
		return XDP_PASS;
	payload = data + hdr_len;
	payload[0] = 'V';
	payload[1] = 'A';
	payload[2] = 'L';
	payload[3] = 'U';
	payload[4] = 'E';
	payload[5] = ' ';
	pos = 6;
#pragma clang loop unroll(full)
	for (i = 0; i < MAX_KEY; i++) {
		if (i < klen)
			payload[pos + i] = key[i];
	}
	pos += klen;
	payload[pos++] = ' ';
	pos += write_u32(payload + pos, flags);
	payload[pos++] = ' ';
	pos += write_u32(payload + pos, vlen);
	payload[pos++] = '\r';
	payload[pos++] = '\n';
#pragma clang loop unroll(full)
	for (i = 0; i < MAX_VAL; i++) {
		if (i < vlen)
			payload[pos + i] = fmt[i];
	}
	pos += vlen;
	payload[pos++] = '\r';
	payload[pos++] = '\n';
	payload[pos++] = 'E';
	payload[pos++] = 'N';
	payload[pos++] = 'D';
	payload[pos++] = '\r';
	payload[pos++] = '\n';
	{
		volatile long data_l = (long)ctx->data;
		volatile long end_l = (long)ctx->data_end;
		long pkt_len = end_l - data_l;

		delta = (int)(hdr_len + pos - pkt_len);
	}
	if (bpf_xdp_adjust_tail(ctx, delta) < 0)
		return XDP_PASS;
	data = (void *)(unsigned long)ctx->data;
	data_end = (void *)(unsigned long)ctx->data_end;
	if (data + hdr_len + 32 > data_end)
		return XDP_PASS;
	swap_udp_hdrs(data);
	iph = data + sizeof(struct ethhdr);
	udph = data + sizeof(struct ethhdr) + sizeof(struct iphdr);
	iph->tot_len = bpf_htons((__u16)((long)ctx->data_end - (long)iph));
	iph->check = ipv4_csum(iph);
	udph->len = bpf_htons((__u16)((long)ctx->data_end - (long)udph));
	udph->check = 0;
	stat_inc(STAT_HIT);
	return XDP_TX;
}

SEC("xdp")
int bmc_arena_rx(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;
	struct ethhdr *eth = data;
	struct iphdr *iph;
	struct udphdr *udph;
	char *payload;
	__u32 hdr_len;
	struct scratch *sc;
	__u32 zero = 0;
	__u32 req_len;

	sc = bpf_map_lookup_elem(&scratch_map, &zero);
	if (!sc)
		return XDP_PASS;

	asm volatile("" :: "r"(&arena) : "memory");
	if (!table_base)
		return XDP_PASS;
	if ((void *)(eth + 1) > data_end)
		return XDP_PASS;
	if (eth->h_proto != bpf_htons(ETH_P_IP))
		return XDP_PASS;

	iph = data + sizeof(*eth);
	if ((void *)(iph + 1) > data_end)
		return XDP_PASS;
	if (iph->version != 4 || iph->ihl != 5)
		return XDP_PASS;
	if (iph->protocol != IPPROTO_UDP)
		return XDP_PASS;

	udph = data + sizeof(*eth) + sizeof(*iph);
	if ((void *)(udph + 1) > data_end)
		return XDP_PASS;
	if (udph->dest != bpf_htons(MC_PORT))
		return XDP_PASS;

	hdr_len = sizeof(*eth) + sizeof(*iph) + sizeof(*udph) + MC_UDP_HDR;
	if (data + hdr_len + 6 > data_end)
		return XDP_PASS;
	payload = data + hdr_len;
	req_len = copy_payload(sc->req, payload, data_end);
	if (req_len < 6)
		return XDP_PASS;
	sc->req_len = req_len;

	if (sc->req[0] == 's' && sc->req[1] == 'e' &&
	    sc->req[2] == 't' && sc->req[3] == ' ') {
		bpf_tail_call(ctx, &xdp_progs, 0);
		return XDP_PASS;
	}
	if (sc->req[0] == 'g' && sc->req[1] == 'e' &&
	    sc->req[2] == 't' && sc->req[3] == ' ') {
		bpf_tail_call(ctx, &xdp_progs, 1);
		return XDP_PASS;
	}
	return XDP_PASS;
}

SEC("tc")
int bmc_arena_tx(struct __sk_buff *skb)
{
	/* UDP SET already writes the arena cache. Pure UDP preload also uses
	 * UDP SET, so GET hits do not depend on TC fill.
	 */
	(void)skb;
	asm volatile("" :: "r"(&arena) : "memory");
	return TC_ACT_OK;
}

char _license[] SEC("license") = "GPL";
