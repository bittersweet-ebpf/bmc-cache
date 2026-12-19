// SPDX-License-Identifier: GPL-2.0
/*
 * Thin-shell XDP + TC eBPF wrapper for bmc_kfunc.ko (Option A baseline).
 *
 * All Memcached GET/SET parsing, 4-way seqcount caching, and packet rewriting
 * live inside bmc_kfunc.ko; eBPF acts purely as the XDP/TC hook trampoline.
 */
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/pkt_cls.h>
#include <linux/udp.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

extern int bpf_bmc_xdp_rx(struct xdp_md *ctx) __ksym;
extern int bpf_bmc_tc_tx(struct __sk_buff *skb) __ksym;

SEC("xdp")
int bmc_kfunc_rx_main(struct xdp_md *ctx)
{
	return bpf_bmc_xdp_rx(ctx);
}

SEC("tc")
int bmc_kfunc_tx_main(struct __sk_buff *skb)
{
	void *data_end = (void *)(long)skb->data_end;
	void *data     = (void *)(long)skb->data;
	struct ethhdr *eth = data;
	struct iphdr *ip   = data + sizeof(*eth);
	struct udphdr *udp = data + sizeof(*eth) + sizeof(*ip);

	if ((void *)(udp + 1) > data_end)
		return TC_ACT_OK;
	if (eth->h_proto != bpf_htons(ETH_P_IP) || ip->protocol != IPPROTO_UDP)
		return TC_ACT_OK;
	if (udp->source != bpf_htons(11211))
		return TC_ACT_OK;

	/* Linearize paged/SG skb (e.g. virtio_net TX) before kfunc inspects payload */
	if (skb->data_end - skb->data < skb->len) {
		if (bpf_skb_pull_data(skb, skb->len) < 0)
			return TC_ACT_OK;
	}

	return bpf_bmc_tc_tx(skb);
}

char _license[] SEC("license") = "GPL";
