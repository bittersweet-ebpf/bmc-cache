// SPDX-License-Identifier: GPL-2.0
/*
 * bmc_kfunc.ko - eBPF + kfunc comparison baseline for Aegean-BMC (Option A).
 *
 * Exports two coarse-grained kfuncs:
 *   - bpf_bmc_xdp_rx(struct xdp_buff *xdp) for BPF_PROG_TYPE_XDP
 *   - bpf_bmc_tc_tx(struct sk_buff *skb)   for BPF_PROG_TYPE_SCHED_CLS
 *
 * Reuses the exact same 4-way lockless-read seqcount cache (bmc_cache.h) and
 * Memcached ASCII protocol helpers (bmc_proto.h) as ext_bmc.ko so any measured
 * difference reflects pure eBPF+kfunc vs. Aegean architectural/wrapper delta.
 */
#define pr_fmt(fmt) "bmc_kfunc: " fmt

#include <linux/bpf.h>
#include <linux/btf.h>
#include <linux/btf_ids.h>
#include <linux/debugfs.h>
#include <linux/if_ether.h>
#include <linux/init.h>
#include <linux/ip.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/percpu.h>
#include <linux/pkt_cls.h>
#include <linux/seq_file.h>
#include <linux/skbuff.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/vmalloc.h>
#include <net/checksum.h>
#include <net/xdp.h>

#include "bmc_cache.h"
#include "bmc_proto.h"

#define BMC_UDP_REPLY_CAP	1450
#define BMC_MAX_KEYS_PER_GET	30

static int port = 11211;
module_param(port, int, 0444);
MODULE_PARM_DESC(port, "Memcached UDP/TCP port (default: 11211)");

static struct bmc_table *g_tbl;
static struct bmc_pcpu_stats __percpu *g_stats;
static char * __percpu *g_multi_buf;
static struct dentry *g_dbg_dir;

/* ==================== XDP Tail Resize (Identical to aegean/core/hook/pkt.c) */

static inline int kfunc_xdp_adjust_tail(struct xdp_buff *xdp, int delta)
{
	u8 *hard_end = xdp_data_hard_end(xdp);
	u8 *data = xdp->data;
	u8 *data_end = xdp->data_end;
	u8 *new_end = data_end + delta;

	if (delta == 0)
		return 0;

	if (unlikely(xdp_buff_has_frags(xdp)))
		return -EOPNOTSUPP;

	if (unlikely(delta < 0 && new_end < data + ETH_HLEN))
		return -EINVAL;

	/* Fast path: adjust tail pointer in-place within DMA page */
	if (likely(new_end <= hard_end)) {
		xdp->data_end = new_end;
		return 0;
	}

	/* Tight tailroom fallback: shift frame left into XDP_PACKET_HEADROOM */
	if (delta > 0) {
		size_t extra = (size_t)(new_end - hard_end);
		size_t cur_len = (size_t)(data_end - data);

		if (data - extra >= (u8 *)xdp->data_hard_start) {
			u8 *new_data = data - extra;

			memmove(new_data, data, cur_len);
			xdp->data = new_data;
			xdp->data_end = new_data + cur_len + delta;
			return 0;
		}
	}
	return -ENOSPC;
}

static inline void bmc_udp_build_reply_hdrs(void *pkt_data, u32 pkt_len,
					    u32 ip_hdr_len, size_t out_len)
{
	struct ethhdr *eth = pkt_data;
	struct iphdr *iph = (struct iphdr *)(eth + 1);
	struct udphdr *udph = (struct udphdr *)((u8 *)iph + ip_hdr_len);
	u8 tmp_mac[ETH_ALEN];
	__be32 tmp_ip;
	__be16 tmp_port;

	memcpy(tmp_mac, eth->h_source, ETH_ALEN);
	memcpy(eth->h_source, eth->h_dest, ETH_ALEN);
	memcpy(eth->h_dest, tmp_mac, ETH_ALEN);

	tmp_ip = iph->saddr;
	iph->saddr = iph->daddr;
	iph->daddr = tmp_ip;

	tmp_port = udph->source;
	udph->source = udph->dest;
	udph->dest = tmp_port;

	iph->tot_len = htons((u16)(pkt_len - sizeof(*eth)));
	iph->check = 0;
	iph->check = ip_fast_csum((const unsigned char *)iph, iph->ihl);

	udph->len = htons((u16)(sizeof(*udph) + sizeof(struct mc_udp_hdr) + out_len));
	udph->check = 0;
}

static inline void bmc_tcp_scan_invalidate(const char *payload, size_t len)
{
	size_t off = 0;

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
}

/* ==================== Exported kfuncs (XDP RX & TC TX) ===================== */

__bpf_kfunc_start_defs();

__bpf_kfunc int bpf_bmc_xdp_rx(struct xdp_buff *xdp)
{
	struct ethhdr *eth;
	struct iphdr *iph;
	u32 ip_hdr_len, pkt_len;

	if (unlikely(!xdp || !g_tbl))
		return XDP_PASS;

	pkt_len = (u32)((u8 *)xdp->data_end - (u8 *)xdp->data);
	if (unlikely(pkt_len < sizeof(*eth) + sizeof(*iph) + sizeof(struct udphdr)))
		return XDP_PASS;

	eth = xdp->data;
	if (unlikely(eth->h_proto != htons(ETH_P_IP)))
		return XDP_PASS;

	iph = (struct iphdr *)(eth + 1);
	if (unlikely(iph->version != 4 || iph->ihl < 5))
		return XDP_PASS;

	ip_hdr_len = (u32)iph->ihl * 4;

	/* --- TCP SET invalidation path --- */
	if (iph->protocol == IPPROTO_TCP) {
		struct tcphdr *tcph;
		u32 tcp_hdr_len, hdr_len;

		if (unlikely(pkt_len < sizeof(*eth) + ip_hdr_len + sizeof(*tcph)))
			return XDP_PASS;

		tcph = (struct tcphdr *)((u8 *)iph + ip_hdr_len);
		if (tcph->dest != htons((u16)port))
			return XDP_PASS;

		tcp_hdr_len = (u32)tcph->doff * 4;
		hdr_len = sizeof(*eth) + ip_hdr_len + tcp_hdr_len;
		if (tcp_hdr_len >= sizeof(*tcph) && pkt_len > hdr_len + 4)
			bmc_tcp_scan_invalidate((const char *)xdp->data + hdr_len,
						pkt_len - hdr_len);
		return XDP_PASS;
	}

	if (unlikely(iph->protocol != IPPROTO_UDP))
		return XDP_PASS;

	/* --- UDP SET / GET fast path --- */
	{
		struct udphdr *udph;
		struct mc_udp_hdr *mch;
		const char *payload;
		u32 hdr_len, payload_len;
		size_t p, key_start, key_len;
		u32 hash;

		hdr_len = sizeof(*eth) + ip_hdr_len + sizeof(*udph) + sizeof(*mch);
		if (unlikely(pkt_len < hdr_len + 6))
			return XDP_PASS;

		udph = (struct udphdr *)((u8 *)iph + ip_hdr_len);
		if (unlikely(udph->dest != htons((u16)port)))
			return XDP_PASS;

		mch = (struct mc_udp_hdr *)(udph + 1);
		if (unlikely(mch->seq_num != 0 || mch->num_dgram != htons(1)))
			return XDP_PASS;

		payload = (const char *)(mch + 1);
		payload_len = pkt_len - hdr_len;

		/* --- UDP SET offload fast path --- */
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
				return XDP_PASS;

			if (unlikely(mc_parse_token(payload, (size_t)crlf, &pos, &key, &klen) < 0 ||
				     mc_parse_u32(payload, (size_t)crlf, &pos, &flags) < 0 ||
				     mc_parse_u32(payload, (size_t)crlf, &pos, &exptime) < 0 ||
				     mc_parse_u32(payload, (size_t)crlf, &pos, &vbytes) < 0))
				return XDP_PASS;

			if (mc_parse_token(payload, (size_t)crlf, &pos, &opt_tok, &opt_len) == 0 &&
			    opt_len == 7 && memcmp(opt_tok, "noreply", 7) == 0)
				noreply = true;

			if (unlikely(klen == 0 || klen > BMC_MAX_KEY))
				return XDP_PASS;

			khash = bmc_fnv1a_32(key, klen);
			line_end = (size_t)crlf + 2;
			total_len = line_end + (size_t)vbytes + 2;

			if (unlikely(vbytes > BMC_MAX_VAL_BYTES || total_len > payload_len ||
				     payload[total_len - 2] != '\r' ||
				     payload[total_len - 1] != '\n')) {
				if (bmc_cache_invalidate(g_tbl, key, (u16)klen, khash))
					this_cpu_inc(g_stats->invalidation_count);
				return XDP_PASS;
			}

			fmt_buf = *this_cpu_ptr(g_multi_buf);
			fmt_len = mc_format_value_entry(fmt_buf, BMC_MAX_ENTRY_DATA,
							key, klen, flags,
							payload + line_end, vbytes);
			if (unlikely(fmt_len == 0 ||
				     !bmc_cache_upsert(g_tbl, key, (u16)klen, khash,
						       fmt_buf, fmt_len))) {
				if (bmc_cache_invalidate(g_tbl, key, (u16)klen, khash))
					this_cpu_inc(g_stats->invalidation_count);
				return XDP_PASS;
			}

			this_cpu_inc(g_stats->set_offload_count);
			this_cpu_inc(g_stats->update_count);

			if (unlikely(noreply))
				return XDP_DROP;

			if (unlikely(kfunc_xdp_adjust_tail(xdp, (int)(hdr_len + 8) - (int)pkt_len) != 0))
				return XDP_PASS;

			memcpy((char *)xdp->data + hdr_len, "STORED\r\n", 8);
			bmc_udp_build_reply_hdrs(xdp->data,
						 (u32)((u8 *)xdp->data_end - (u8 *)xdp->data),
						 ip_hdr_len, 8);
			return XDP_TX;
		}

		if (unlikely(payload[0] != 'g' || payload[1] != 'e' ||
			     payload[2] != 't' || payload[3] != ' '))
			return XDP_PASS;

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
			return XDP_PASS;
		}

		/* Ultra-fast single-GET path: direct 1-memcpy write into packet */
		if (likely(p + 1 < payload_len &&
			   payload[p] == '\r' && payload[p + 1] == '\n')) {
			struct bmc_bucket *b = &g_tbl->buckets[hash & BMC_BUCKET_MASK];
			u16 dlen = 0;
			int w = bmc_cache_probe_way(b, hash, (u16)key_len, &dlen);
			size_t out_len, copied = 0;
			int delta;
			char key_copy[BMC_MAX_KEY];

			if (unlikely(w < 0 || dlen == 0 || dlen + 5 > BMC_UDP_REPLY_CAP)) {
				this_cpu_inc(g_stats->miss_count);
				return XDP_PASS;
			}

			memcpy(key_copy, payload + key_start, key_len);

			out_len = (size_t)dlen + 5;
			delta = (int)(hdr_len + out_len) - (int)pkt_len;
			if (unlikely(kfunc_xdp_adjust_tail(xdp, delta) != 0)) {
				this_cpu_inc(g_stats->miss_count);
				return XDP_PASS;
			}

			if (likely(bmc_entry_read(&b->ways[w], key_copy, (u16)key_len,
						  hash, (char *)xdp->data + hdr_len,
						  dlen, dlen, &copied))) {
				memcpy((char *)xdp->data + hdr_len + dlen, "END\r\n", 5);
				bmc_udp_build_reply_hdrs(xdp->data,
							 (u32)((u8 *)xdp->data_end - (u8 *)xdp->data),
							 ip_hdr_len, out_len);
				this_cpu_inc(g_stats->hit_count);
				return XDP_TX;
			}

			/* Rare collision/concurrent resize: restore request & pass */
			kfunc_xdp_adjust_tail(xdp,
					      (int)(hdr_len + 6 + key_len) -
					      (int)((u8 *)xdp->data_end - (u8 *)xdp->data));
			memcpy((char *)xdp->data + hdr_len, "get ", 4);
			memcpy((char *)xdp->data + hdr_len + 4, key_copy, key_len);
			((char *)xdp->data)[hdr_len + 4 + key_len] = '\r';
			((char *)xdp->data)[hdr_len + 5 + key_len] = '\n';
			this_cpu_inc(g_stats->miss_count);
			return XDP_PASS;
		}

		/* Multi-GET path */
		{
			ssize_t crlf = mc_find_crlf(payload, payload_len);
			char *reply_buf = *this_cpu_ptr(g_multi_buf);
			size_t pos = 4, out_len = 0;
			int nkeys = 0, delta;

			if (crlf < 5)
				return XDP_PASS;

			while (pos < (size_t)crlf && nkeys < BMC_MAX_KEYS_PER_GET) {
				const char *key;
				size_t klen, entry_len = 0;
				u32 khash;

				if (mc_parse_token(payload, (size_t)crlf, &pos,
						   &key, &klen) < 0)
					break;
				if (klen > BMC_MAX_KEY) {
					this_cpu_inc(g_stats->miss_count);
					return XDP_PASS;
				}
				khash = bmc_fnv1a_32(key, klen);
				if (out_len + 5 >= BMC_UDP_REPLY_CAP ||
				    !bmc_cache_lookup(g_tbl, key, (u16)klen, khash,
						      reply_buf + out_len,
						      BMC_UDP_REPLY_CAP - 5 - out_len,
						      &entry_len)) {
					this_cpu_inc(g_stats->miss_count);
					return XDP_PASS;
				}
				out_len += entry_len;
				nkeys++;
			}

			if (nkeys == 0 || out_len + 5 > BMC_UDP_REPLY_CAP)
				return XDP_PASS;

			memcpy(reply_buf + out_len, "END\r\n", 5);
			out_len += 5;

			delta = (int)(hdr_len + out_len) - (int)pkt_len;
			if (kfunc_xdp_adjust_tail(xdp, delta) != 0)
				return XDP_PASS;

			memcpy((char *)xdp->data + hdr_len, reply_buf, out_len);
			bmc_udp_build_reply_hdrs(xdp->data,
						 (u32)((u8 *)xdp->data_end - (u8 *)xdp->data),
						 ip_hdr_len, out_len);
			this_cpu_add(g_stats->hit_count, nkeys);
			return XDP_TX;
		}
	}
}

__bpf_kfunc int bpf_bmc_tc_tx(struct sk_buff *skb)
{
	struct ethhdr *eth;
	struct iphdr *iph;
	struct udphdr *udph;
	struct mc_udp_hdr *mch;
	const char *payload;
	u32 ip_hdr_len, hdr_len, payload_len, lin_len;
	int filled;

	if (unlikely(!skb || !g_tbl))
		return TC_ACT_OK;

	/* TC BPF wrapper calls bpf_skb_pull_data() beforehand; guard nonlinear safely */
	lin_len = skb_headlen(skb);
	if (unlikely(lin_len < sizeof(*eth) + sizeof(*iph) + sizeof(*udph) + sizeof(*mch) + 8))
		return TC_ACT_OK;

	eth = (struct ethhdr *)skb->data;
	if (eth->h_proto != htons(ETH_P_IP))
		return TC_ACT_OK;

	iph = (struct iphdr *)(eth + 1);
	if (iph->version != 4 || iph->ihl < 5 || iph->protocol != IPPROTO_UDP)
		return TC_ACT_OK;

	ip_hdr_len = (u32)iph->ihl * 4;
	hdr_len = sizeof(*eth) + ip_hdr_len + sizeof(*udph) + sizeof(*mch);
	if (lin_len < hdr_len + 8)
		return TC_ACT_OK;

	udph = (struct udphdr *)((u8 *)iph + ip_hdr_len);
	if (udph->source != htons((u16)port))
		return TC_ACT_OK;

	mch = (struct mc_udp_hdr *)(udph + 1);
	if (mch->num_dgram != htons(1))
		return TC_ACT_OK;

	payload = (const char *)(mch + 1);
	payload_len = lin_len - hdr_len;

	if (memcmp(payload, "VALUE ", 6) != 0)
		return TC_ACT_OK;

	this_cpu_inc(g_stats->get_resp_count);

	filled = mc_scan_and_fill_values(g_tbl, payload, payload_len);
	if (filled > 0)
		this_cpu_add(g_stats->update_count, filled);

	return TC_ACT_OK;
}

__bpf_kfunc_end_defs();

BTF_KFUNCS_START(bmc_xdp_kfunc_ids)
BTF_ID_FLAGS(func, bpf_bmc_xdp_rx, 0)
BTF_KFUNCS_END(bmc_xdp_kfunc_ids)

static const struct btf_kfunc_id_set bmc_xdp_kfunc_set = {
	.owner  = THIS_MODULE,
	.set    = &bmc_xdp_kfunc_ids,
	.filter = NULL,
};

BTF_KFUNCS_START(bmc_tc_kfunc_ids)
BTF_ID_FLAGS(func, bpf_bmc_tc_tx, 0)
BTF_KFUNCS_END(bmc_tc_kfunc_ids)

static const struct btf_kfunc_id_set bmc_tc_kfunc_set = {
	.owner  = THIS_MODULE,
	.set    = &bmc_tc_kfunc_ids,
	.filter = NULL,
};

/* ==================== Debugfs Observability ================================ */

static int bmc_kfunc_stats_show(struct seq_file *m, void *v)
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

	seq_puts(m, "=== eBPF+kfunc BMC (bmc_kfunc.ko) Statistics ===\n");
	seq_printf(m, "config : port=%d\n", port);
	seq_printf(m, "cache  : buckets=%u ways=%u slots=%u\n",
		   BMC_BUCKETS, BMC_WAYS, BMC_BUCKETS * BMC_WAYS);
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
DEFINE_SHOW_ATTRIBUTE(bmc_kfunc_stats);

/* ==================== Module Init / Exit =================================== */

static int __init bmc_kfunc_init(void)
{
	int cpu, err;

	g_stats = alloc_percpu(struct bmc_pcpu_stats);
	if (!g_stats)
		return -ENOMEM;

	g_multi_buf = alloc_percpu(char *);
	if (!g_multi_buf) {
		err = -ENOMEM;
		goto err_stats;
	}
	for_each_possible_cpu(cpu) {
		char *buf = kmalloc_node(BMC_UDP_REPLY_CAP, GFP_KERNEL,
					 cpu_to_node(cpu));
		if (!buf) {
			err = -ENOMEM;
			goto err_buf;
		}
		*per_cpu_ptr(g_multi_buf, cpu) = buf;
	}

	g_tbl = vzalloc(sizeof(*g_tbl));
	if (!g_tbl) {
		err = -ENOMEM;
		goto err_buf;
	}
	bmc_table_init_fresh(g_tbl);

	err = register_btf_kfunc_id_set(BPF_PROG_TYPE_XDP, &bmc_xdp_kfunc_set);
	if (err) {
		pr_err("register_btf_kfunc_id_set(XDP) failed: %d\n", err);
		goto err_tbl;
	}

	err = register_btf_kfunc_id_set(BPF_PROG_TYPE_SCHED_CLS, &bmc_tc_kfunc_set);
	if (err) {
		pr_err("register_btf_kfunc_id_set(SCHED_CLS) failed: %d\n", err);
		goto err_tbl;
	}

	g_dbg_dir = debugfs_create_dir("bmc_kfunc", NULL);
	if (!IS_ERR_OR_NULL(g_dbg_dir))
		debugfs_create_file("stats", 0444, g_dbg_dir, NULL,
				    &bmc_kfunc_stats_fops);

	pr_info("loaded (port=%d, table=%zu MB)\n", port, sizeof(*g_tbl) >> 20);
	return 0;

err_tbl:
	vfree(g_tbl);
	g_tbl = NULL;
err_buf:
	for_each_possible_cpu(cpu) {
		kfree(*per_cpu_ptr(g_multi_buf, cpu));
		*per_cpu_ptr(g_multi_buf, cpu) = NULL;
	}
	free_percpu(g_multi_buf);
	g_multi_buf = NULL;
err_stats:
	free_percpu(g_stats);
	g_stats = NULL;
	return err;
}

static void __exit bmc_kfunc_exit(void)
{
	int cpu;

	debugfs_remove_recursive(g_dbg_dir);
	g_dbg_dir = NULL;

	vfree(g_tbl);
	g_tbl = NULL;

	if (g_multi_buf) {
		for_each_possible_cpu(cpu) {
			kfree(*per_cpu_ptr(g_multi_buf, cpu));
			*per_cpu_ptr(g_multi_buf, cpu) = NULL;
		}
		free_percpu(g_multi_buf);
		g_multi_buf = NULL;
	}

	free_percpu(g_stats);
	g_stats = NULL;

	pr_info("unloaded\n");
}

module_init(bmc_kfunc_init);
module_exit(bmc_kfunc_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Aegean Project");
MODULE_DESCRIPTION("eBPF+kfunc Memcached UDP GET/SET cache baseline (Option A)");
MODULE_VERSION("0.1");
