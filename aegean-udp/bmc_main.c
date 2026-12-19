// SPDX-License-Identifier: GPL-2.0
/*
 * ext_bmc.ko - Aegean L4 UDP socket implementation of BMC (NSDI'21) using only
 * include/aegean.h AEGEAN_HOOK_SOCK_DGRAM and persistent memory
 * (aegean_mem_acquire) — zero XDP/bpf_prog hacks, zero L2/L3/L4 header parsing.
 *
 *   - on_rx (softirq udp_sk->encap_rcv before sk_receive_queue enqueue):
 *       * UDP GET (single-key & multi-key): lockless 4-way seqcount lookup,
 *         in-place sk_buff reply via AEGEAN_DGRAM_REPLY (zero userspace wakeup)
 *       * UDP SET offload: in-kernel upsert + "STORED\r\n" reply
 *   - on_tx (passive slow-path udp_prot.sendmsg observer):
 *       * UDP VALUE response: populate/update 4-way cache
 */
#define pr_fmt(fmt) "aegean_bmc: " fmt

#include <linux/debugfs.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/percpu.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/string.h>

#include "aegean.h"
#include "bmc_cache.h"
#include "bmc_proto.h"

#define BMC_UDP_CHUNK_MAX	1400	/* Memcached UDP_MAX_PAYLOAD_SIZE */
#define BMC_UDP_REPLY_CAP	1450
#define BMC_UDP_BUF_CAP		(sizeof(struct mc_udp_hdr) + BMC_UDP_REPLY_CAP)
#define BMC_UDP_MULTI_CAP	16384	/* Multi-datagram Multi-GET assembly buffer */
#define BMC_MAX_KEYS_PER_GET	30

static int port = 11211;
module_param(port, int, 0444);
MODULE_PARM_DESC(port, "Memcached UDP port (default: 11211)");

static bool clear_on_exit;
module_param(clear_on_exit, bool, 0644);
MODULE_PARM_DESC(clear_on_exit, "Destroy persistent cache memory on module unload");

static struct bmc_table *g_tbl;
static struct bmc_pcpu_stats __percpu *g_stats;
static char * __percpu *g_reply_buf;
static char * __percpu *g_fmt_buf;
static char * __percpu *g_multi_buf;
static bool g_reused;

static struct aegean_handle *h_dgram;
static struct aegean_handle *h_tcp_inv;
static struct dentry *g_dbg_dir;

/* ==================== 1. UDP RX Fast Path (GET & SET Offload) ============== */

static enum aegean_dgram_act bmc_udp_rx(struct aegean_dgram_ctx *dctx,
					const u8 *ubuf, size_t len,
					struct aegean_dgram_verdict *verdict,
					void *priv)
{
	const struct mc_udp_hdr *mch;
	const char *payload;
	char *reply_buf;
	size_t payload_len, p, key_start, key_len;
	u32 hash;

	if (unlikely(!g_tbl || len < sizeof(*mch) + 6))
		return AEGEAN_DGRAM_PASS;

	mch = (const struct mc_udp_hdr *)ubuf;
	if (unlikely(mch->seq_num != 0 || mch->num_dgram != htons(1)))
		return AEGEAN_DGRAM_PASS;

	payload = (const char *)(mch + 1);
	payload_len = len - sizeof(*mch);
	reply_buf = *this_cpu_ptr(g_reply_buf);

	/* --- UDP SET offload fast path (in-kernel upsert + "STORED\r\n") --- */
	if (payload[0] == 's' && payload[1] == 'e' &&
	    payload[2] == 't' && payload[3] == ' ') {
		ssize_t crlf = mc_find_crlf(payload, payload_len);
		size_t pos = 4, klen, line_end, total_len, fmt_len;
		const char *key, *opt_tok;
		size_t opt_len;
		u32 flags, exptime, vbytes, khash;
		bool noreply = false;
		char *fmt_buf;

		this_cpu_inc(g_stats->set_recv_count);
		if (unlikely(crlf < 11))
			return AEGEAN_DGRAM_PASS;

		if (unlikely(mc_parse_token(payload, (size_t)crlf, &pos, &key, &klen) < 0 ||
			     mc_parse_u32(payload, (size_t)crlf, &pos, &flags) < 0 ||
			     mc_parse_u32(payload, (size_t)crlf, &pos, &exptime) < 0 ||
			     mc_parse_u32(payload, (size_t)crlf, &pos, &vbytes) < 0))
			return AEGEAN_DGRAM_PASS;

		if (mc_parse_token(payload, (size_t)crlf, &pos, &opt_tok, &opt_len) == 0 &&
		    opt_len == 7 && memcmp(opt_tok, "noreply", 7) == 0)
			noreply = true;

		if (unlikely(klen == 0 || klen > BMC_MAX_KEY))
			return AEGEAN_DGRAM_PASS;

		khash = bmc_fnv1a_32(key, klen);
		line_end = (size_t)crlf + 2;
		total_len = line_end + (size_t)vbytes + 2;

		if (unlikely(vbytes > BMC_MAX_VAL_BYTES || total_len > payload_len ||
			     payload[total_len - 2] != '\r' ||
			     payload[total_len - 1] != '\n')) {
			if (bmc_cache_invalidate(g_tbl, key, (u16)klen, khash))
				this_cpu_inc(g_stats->invalidation_count);
			return AEGEAN_DGRAM_PASS;
		}

		fmt_buf = *this_cpu_ptr(g_fmt_buf);
		fmt_len = mc_format_value_entry(fmt_buf, BMC_MAX_ENTRY_DATA,
						key, klen, flags,
						payload + line_end, vbytes);
		if (unlikely(fmt_len == 0 ||
			     !bmc_cache_upsert(g_tbl, key, (u16)klen, khash,
					       fmt_buf, fmt_len))) {
			if (bmc_cache_invalidate(g_tbl, key, (u16)klen, khash))
				this_cpu_inc(g_stats->invalidation_count);
			return AEGEAN_DGRAM_PASS;
		}

		this_cpu_inc(g_stats->set_offload_count);
		this_cpu_inc(g_stats->update_count);

		if (unlikely(noreply))
			return AEGEAN_DGRAM_DROP;

		memcpy(reply_buf, mch, sizeof(*mch));
		memcpy(reply_buf + sizeof(*mch), "STORED\r\n", 8);
		verdict->reply_buf = reply_buf;
		verdict->reply_len = sizeof(*mch) + 8;
		return AEGEAN_DGRAM_REPLY;
	}

	/* --- UDP GET fast path --- */
	if (unlikely(payload[0] != 'g' || payload[1] != 'e' ||
		     payload[2] != 't' || payload[3] != ' '))
		return AEGEAN_DGRAM_PASS;

	this_cpu_inc(g_stats->get_recv_count);

	/* Single-pass fused scan + FNV-1a hash of the first key */
	p = 4;
	while (p < payload_len && payload[p] == ' ')
		p++;
	key_start = p;
	hash = BMC_FNV_OFFSET_32;
	while (p < payload_len) {
		u8 ch = (u8)payload[p];

		if (ch == '\r' || ch == ' ')
			break;
		hash ^= ch;
		hash *= BMC_FNV_PRIME_32;
		p++;
	}
	key_len = p - key_start;
	if (unlikely(key_len == 0 || key_len > BMC_MAX_KEY)) {
		this_cpu_inc(g_stats->miss_count);
		return AEGEAN_DGRAM_PASS;
	}

	/* Fast single-GET path */
	if (likely(p + 1 < payload_len &&
		   payload[p] == '\r' && payload[p + 1] == '\n')) {
		struct bmc_bucket *b = &g_tbl->buckets[hash & BMC_BUCKET_MASK];
		u16 dlen = 0;
		int w = bmc_cache_probe_way(b, hash, (u16)key_len, &dlen);
		size_t copied = 0;

		if (unlikely(w < 0 || dlen == 0 || dlen + 5 > BMC_UDP_REPLY_CAP)) {
			this_cpu_inc(g_stats->miss_count);
			return AEGEAN_DGRAM_PASS;
		}

		if (likely(bmc_entry_read(&b->ways[w], payload + key_start,
					  (u16)key_len, hash,
					  reply_buf + sizeof(*mch),
					  dlen, dlen, &copied))) {
			memcpy(reply_buf, mch, sizeof(*mch));
			memcpy(reply_buf + sizeof(*mch) + copied, "END\r\n", 5);
			verdict->reply_buf = reply_buf;
			verdict->reply_len = sizeof(*mch) + copied + 5;
			this_cpu_inc(g_stats->hit_count);
			return AEGEAN_DGRAM_REPLY;
		}

		this_cpu_inc(g_stats->miss_count);
		return AEGEAN_DGRAM_PASS;
	}

	/* Multi-GET path (supports both single-datagram and >MTU multi-datagram) */
	{
		ssize_t crlf = mc_find_crlf(payload, payload_len);
		char *multi_buf = *this_cpu_ptr(g_multi_buf);
		char *multi_body = multi_buf + sizeof(*mch);
		size_t pos = 4, out_len = 0;
		int nkeys = 0;

		if (crlf < 5)
			return AEGEAN_DGRAM_PASS;

		while (pos < (size_t)crlf && nkeys < BMC_MAX_KEYS_PER_GET) {
			const char *key;
			size_t klen, entry_len = 0;
			u32 khash;

			if (mc_parse_token(payload, (size_t)crlf, &pos,
					   &key, &klen) < 0)
				break;
			if (klen > BMC_MAX_KEY) {
				this_cpu_inc(g_stats->miss_count);
				return AEGEAN_DGRAM_PASS;
			}
			khash = bmc_fnv1a_32(key, klen);
			if (out_len + 5 >= BMC_UDP_MULTI_CAP ||
			    !bmc_cache_lookup(g_tbl, key, (u16)klen, khash,
					      multi_body + out_len,
					      BMC_UDP_MULTI_CAP - 5 - out_len,
					      &entry_len)) {
				this_cpu_inc(g_stats->miss_count);
				return AEGEAN_DGRAM_PASS;
			}
			out_len += entry_len;
			nkeys++;
		}

		if (nkeys == 0 || out_len + 5 > BMC_UDP_MULTI_CAP)
			return AEGEAN_DGRAM_PASS;

		memcpy(multi_body + out_len, "END\r\n", 5);
		out_len += 5;

		/* Fast path: fits in a single UDP datagram (<= 1400B, zero extra copy) */
		if (out_len <= BMC_UDP_CHUNK_MAX) {
			memcpy(multi_buf, mch, sizeof(*mch));
			verdict->reply_buf = multi_buf;
			verdict->reply_len = sizeof(*mch) + out_len;
			this_cpu_add(g_stats->hit_count, nkeys);
			return AEGEAN_DGRAM_REPLY;
		}

		/*
		 * Multi-datagram Memcached UDP fan-out (1-to-N):
		 * Split into UDP_MAX_PAYLOAD_SIZE (1400B) chunks with standard
		 * Memcached UDP headers (req_id, seq_num=i, num_dgram=N).
		 * First N-1 datagrams use aegean_dgram_emit_parts(); final
		 * datagram reuses the incoming sk_buff via AEGEAN_DGRAM_REPLY.
		 */
		{
			u16 n_dgrams = (u16)((out_len + BMC_UDP_CHUNK_MAX - 1) /
					     BMC_UDP_CHUNK_MAX);
			size_t off = 0;
			u16 seq;

			for (seq = 0; seq < n_dgrams - 1; seq++) {
				struct mc_udp_hdr hdr;
				size_t chunk = BMC_UDP_CHUNK_MAX;

				hdr.req_id    = mch->req_id;
				hdr.seq_num   = htons(seq);
				hdr.num_dgram = htons(n_dgrams);
				hdr.unused    = 0;

				if (unlikely(aegean_dgram_emit_parts(dctx,
								     &hdr, sizeof(hdr),
								     multi_body + off, chunk) != 0))
					return seq == 0 ? AEGEAN_DGRAM_PASS
							: AEGEAN_DGRAM_DROP;
				off += chunk;
			}

			/* Final datagram */
			{
				struct mc_udp_hdr hdr;
				size_t rem = out_len - off;

				hdr.req_id    = mch->req_id;
				hdr.seq_num   = htons(n_dgrams - 1);
				hdr.num_dgram = htons(n_dgrams);
				hdr.unused    = 0;

				memcpy(reply_buf, &hdr, sizeof(hdr));
				memcpy(reply_buf + sizeof(hdr),
				       multi_body + off, rem);
				verdict->reply_buf = reply_buf;
				verdict->reply_len = sizeof(hdr) + rem;
				this_cpu_add(g_stats->hit_count, nkeys);
				return AEGEAN_DGRAM_REPLY;
			}
		}
	}
}

/* ==================== 2. UDP Slow-Path TX Cache Fill ======================= */

static void bmc_udp_tx(struct aegean_dgram_ctx *dctx,
		       const u8 *ubuf, size_t len, void *priv)
{
	const struct mc_udp_hdr *mch;
	const char *payload;
	size_t payload_len;
	int filled;

	if (unlikely(!g_tbl || len < sizeof(*mch) + 8))
		return;

	mch = (const struct mc_udp_hdr *)ubuf;
	if (unlikely(mch->num_dgram == 0))
		return;

	payload = (const char *)(mch + 1);
	payload_len = len - sizeof(*mch);

	filled = mc_scan_and_fill_values(g_tbl, payload, payload_len);
	if (filled > 0) {
		this_cpu_inc(g_stats->get_resp_count);
		this_cpu_add(g_stats->update_count, filled);
	}
}

/* ==================== 2b. TCP SET Passive Cache Invalidation =============== */

static enum aegean_stream_act bmc_tcp_inv_rx(struct aegean_stream_ctx *sctx,
					     const u8 *ubuf, size_t len,
					     struct aegean_stream_verdict *verdict,
					     void *priv)
{
	const char *payload = (const char *)ubuf;
	size_t off = 0;

	if (unlikely(!g_tbl || len < 6))
		return AEGEAN_STREAM_PASSTHROUGH;

	while (off + 5 < len) {
		if (payload[off] == 's' && payload[off + 1] == 'e' &&
		    payload[off + 2] == 't' && payload[off + 3] == ' ') {
			size_t p = off + 4;
			size_t kstart, klen;
			u32 hash = BMC_FNV_OFFSET_32;

			this_cpu_inc(g_stats->set_recv_count);
			while (p < len && payload[p] == ' ')
				p++;
			kstart = p;
			while (p < len && payload[p] != ' ' &&
			       payload[p] != '\r' && payload[p] != '\n') {
				hash ^= (u8)payload[p];
				hash *= BMC_FNV_PRIME_32;
				p++;
			}
			klen = p - kstart;
			if (klen > 0 && klen <= BMC_MAX_KEY &&
			    p < len && payload[p] == ' ') {
				if (bmc_cache_invalidate(g_tbl,
							 payload + kstart,
							 (u16)klen, hash))
					this_cpu_inc(g_stats->invalidation_count);
			}
			off = p;
		} else {
			off++;
		}
	}

	return AEGEAN_STREAM_PASSTHROUGH;
}

/* ==================== 3. Debugfs Observability ============================= */

static int bmc_stats_show(struct seq_file *m, void *v)
{
	struct bmc_pcpu_stats agg;
	int cpu;

	memset(&agg, 0, sizeof(agg));
	for_each_possible_cpu(cpu) {
		const struct bmc_pcpu_stats *s = per_cpu_ptr(g_stats, cpu);

		agg.get_recv_count     += READ_ONCE(s->get_recv_count);
		agg.set_recv_count     += READ_ONCE(s->set_recv_count);
		agg.set_offload_count  += READ_ONCE(s->set_offload_count);
		agg.get_resp_count     += READ_ONCE(s->get_resp_count);
		agg.hit_count          += READ_ONCE(s->hit_count);
		agg.miss_count         += READ_ONCE(s->miss_count);
		agg.update_count       += READ_ONCE(s->update_count);
		agg.invalidation_count += READ_ONCE(s->invalidation_count);
	}

	seq_puts(m, "=== Aegean-BMC (ext_bmc.ko, SOCK_DGRAM) Statistics ===\n");
	seq_printf(m, "config : port=%d\n", port);
	seq_printf(m, "cache  : buckets=%u ways=%u slots=%u reused=%d reloads=%llu\n",
		   BMC_BUCKETS, BMC_WAYS, BMC_BUCKETS * BMC_WAYS,
		   g_reused, g_tbl ? g_tbl->reload_count : 0ULL);
	seq_printf(m, "STAT get_recv_count %llu\n", agg.get_recv_count);
	seq_printf(m, "STAT set_recv_count %llu\n", agg.set_recv_count);
	seq_printf(m, "STAT set_offload_count %llu\n", agg.set_offload_count);
	seq_printf(m, "STAT get_resp_count %llu\n", agg.get_resp_count);
	seq_printf(m, "STAT hit_count %llu\n", agg.hit_count);
	seq_printf(m, "STAT miss_count %llu\n", agg.miss_count);
	seq_printf(m, "STAT update_count %llu\n", agg.update_count);
	seq_printf(m, "STAT invalidation_count %llu\n", agg.invalidation_count);
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(bmc_stats);

/* ==================== 4. Module Init / Exit ================================ */

static int __init ext_bmc_init(void)
{
	struct aegean_hook_desc desc;
	int cpu, err = 0;

	if (port <= 0 || port > 65535) {
		pr_err("invalid port=%d\n", port);
		return -EINVAL;
	}

	g_stats = alloc_percpu(struct bmc_pcpu_stats);
	if (!g_stats)
		return -ENOMEM;

	g_reply_buf = alloc_percpu(char *);
	if (!g_reply_buf) {
		err = -ENOMEM;
		goto err_stats;
	}
	for_each_possible_cpu(cpu) {
		char *buf = kmalloc_node(BMC_UDP_BUF_CAP, GFP_KERNEL,
					 cpu_to_node(cpu));
		if (!buf) {
			err = -ENOMEM;
			goto err_reply;
		}
		*per_cpu_ptr(g_reply_buf, cpu) = buf;
	}

	g_fmt_buf = alloc_percpu(char *);
	if (!g_fmt_buf) {
		err = -ENOMEM;
		goto err_reply;
	}
	for_each_possible_cpu(cpu) {
		char *buf = kmalloc_node(BMC_MAX_ENTRY_DATA, GFP_KERNEL,
					 cpu_to_node(cpu));
		if (!buf) {
			err = -ENOMEM;
			goto err_fmt;
		}
		*per_cpu_ptr(g_fmt_buf, cpu) = buf;
	}

	g_multi_buf = alloc_percpu(char *);
	if (!g_multi_buf) {
		err = -ENOMEM;
		goto err_fmt;
	}
	for_each_possible_cpu(cpu) {
		char *buf = kmalloc_node(sizeof(struct mc_udp_hdr) + BMC_UDP_MULTI_CAP,
					 GFP_KERNEL, cpu_to_node(cpu));
		if (!buf) {
			err = -ENOMEM;
			goto err_multi;
		}
		*per_cpu_ptr(g_multi_buf, cpu) = buf;
	}

	g_tbl = aegean_mem_acquire(BMC_MEM_NAME, sizeof(*g_tbl),
				   BMC_LAYOUT_VER, &g_reused);
	if (!g_tbl) {
		err = -ENOMEM;
		goto err_multi;
	}

	if (!g_reused || g_tbl->magic != BMC_TABLE_MAGIC)
		bmc_table_init_fresh(g_tbl);
	else
		g_tbl->reload_count++;

	memset(&desc, 0, sizeof(desc));
	desc.slot_name   = "bmc_udp_dgram";
	desc.type        = AEGEAN_HOOK_SOCK_DGRAM;
	desc.dgram.port  = (u16)port;
	desc.dgram.on_rx = bmc_udp_rx;
	desc.dgram.on_tx = bmc_udp_tx;

	h_dgram = aegean_hook_register(&desc);
	if (IS_ERR(h_dgram)) {
		err = PTR_ERR(h_dgram);
		h_dgram = NULL;
		goto err_mem;
	}

	memset(&desc, 0, sizeof(desc));
	desc.slot_name    = "bmc_tcp_inv";
	desc.type         = AEGEAN_HOOK_SOCK_STREAM;
	desc.stream.port  = (u16)port;
	desc.stream.on_rx = bmc_tcp_inv_rx;
	desc.stream.on_tx = NULL;

	h_tcp_inv = aegean_hook_register(&desc);
	if (IS_ERR(h_tcp_inv)) {
		err = PTR_ERR(h_tcp_inv);
		h_tcp_inv = NULL;
		goto err_dgram;
	}

	g_dbg_dir = debugfs_create_dir("aegean_bmc", NULL);
	if (!IS_ERR_OR_NULL(g_dbg_dir))
		debugfs_create_file("stats", 0444, g_dbg_dir, NULL,
				    &bmc_stats_fops);

	pr_info("loaded (SOCK_DGRAM+TCP_INV port=%d reused=%d reloads=%llu)\n",
		port, g_reused, g_tbl->reload_count);
	return 0;

err_dgram:
	aegean_hook_unregister(h_dgram);
	h_dgram = NULL;
err_mem:
	aegean_mem_put(g_tbl);
	g_tbl = NULL;
err_multi:
	for_each_possible_cpu(cpu) {
		kfree(*per_cpu_ptr(g_multi_buf, cpu));
		*per_cpu_ptr(g_multi_buf, cpu) = NULL;
	}
	free_percpu(g_multi_buf);
	g_multi_buf = NULL;
err_fmt:
	for_each_possible_cpu(cpu) {
		kfree(*per_cpu_ptr(g_fmt_buf, cpu));
		*per_cpu_ptr(g_fmt_buf, cpu) = NULL;
	}
	free_percpu(g_fmt_buf);
	g_fmt_buf = NULL;
err_reply:
	for_each_possible_cpu(cpu) {
		kfree(*per_cpu_ptr(g_reply_buf, cpu));
		*per_cpu_ptr(g_reply_buf, cpu) = NULL;
	}
	free_percpu(g_reply_buf);
	g_reply_buf = NULL;
err_stats:
	free_percpu(g_stats);
	g_stats = NULL;
	pr_err("init failed (err=%d)\n", err);
	return err;
}

static void __exit ext_bmc_exit(void)
{
	int cpu;

	debugfs_remove(g_dbg_dir);
	g_dbg_dir = NULL;

	aegean_hook_unregister(h_tcp_inv);
	aegean_hook_unregister(h_dgram);
	h_tcp_inv = h_dgram = NULL;

	if (clear_on_exit && g_tbl) {
		aegean_mem_put(g_tbl);
		aegean_mem_destroy(BMC_MEM_NAME);
	} else {
		aegean_mem_put(g_tbl);
	}
	g_tbl = NULL;

	if (g_multi_buf) {
		for_each_possible_cpu(cpu) {
			kfree(*per_cpu_ptr(g_multi_buf, cpu));
			*per_cpu_ptr(g_multi_buf, cpu) = NULL;
		}
		free_percpu(g_multi_buf);
		g_multi_buf = NULL;
	}

	if (g_fmt_buf) {
		for_each_possible_cpu(cpu) {
			kfree(*per_cpu_ptr(g_fmt_buf, cpu));
			*per_cpu_ptr(g_fmt_buf, cpu) = NULL;
		}
		free_percpu(g_fmt_buf);
		g_fmt_buf = NULL;
	}

	if (g_reply_buf) {
		for_each_possible_cpu(cpu) {
			kfree(*per_cpu_ptr(g_reply_buf, cpu));
			*per_cpu_ptr(g_reply_buf, cpu) = NULL;
		}
		free_percpu(g_reply_buf);
		g_reply_buf = NULL;
	}

	free_percpu(g_stats);
	g_stats = NULL;

	pr_info("unloaded\n");
}

module_init(ext_bmc_init);
module_exit(ext_bmc_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Aegean Project");
MODULE_DESCRIPTION("Aegean-BMC: In-kernel Memcached UDP socket cache extension");
MODULE_VERSION("0.2");
