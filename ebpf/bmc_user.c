/*
 *  Software Name : bmc-cache
 *  SPDX-FileCopyrightText: Copyright (c) 2021 Orange
 *  SPDX-License-Identifier: LGPL-2.1-only
 *
 *  This software is distributed under the
 *  GNU Lesser General Public License v2.1 only.
 *
 *  Author: Yoann GHIGOFF <yoann.ghigoff@orange.com> et al.
 *  Adapted for libbpf 1.x APIs.
 */

#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/resource.h>
#include <linux/bpf.h>
#include <linux/if_link.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#if defined(__has_include)
# if __has_include(<bpf/libbpf_version.h>)
#  include <bpf/libbpf_version.h>
# endif
#endif

#include "bmc_common.h"

#if !defined(LIBBPF_MAJOR_VERSION) || \
    (LIBBPF_MAJOR_VERSION == 0 && LIBBPF_MINOR_VERSION < 7)
static inline int bmc_xdp_attach(int ifindex, int prog_fd, __u32 flags)
{
	return bpf_set_link_xdp_fd(ifindex, prog_fd, flags);
}

static inline int bmc_xdp_detach(int ifindex, __u32 flags)
{
	return bpf_set_link_xdp_fd(ifindex, -1, flags);
}
#else
static inline int bmc_xdp_attach(int ifindex, int prog_fd, __u32 flags)
{
	return bpf_xdp_attach(ifindex, prog_fd, flags, NULL);
}

static inline int bmc_xdp_detach(int ifindex, __u32 flags)
{
	return bpf_xdp_detach(ifindex, flags, NULL);
}
#endif

#define BPF_SYSFS_ROOT      "/sys/fs/bpf"
#define STATS_PATH          "/tmp/bmc_stats.txt"
#define STATS_INTERVAL_PATH "/tmp/bmc_stats_interval.txt"

static int nr_cpus = 0;

struct bpf_progs_desc {
	const char *func_name;
	const char *pin_name;
	enum bpf_prog_type type;
	unsigned char pin;
	int map_prog_idx;
	struct bpf_program *prog;
};

static struct bpf_progs_desc progs[] = {
	{"bmc_rx_filter_main",        "bmc_rx_filter",        BPF_PROG_TYPE_XDP,       0, -1, NULL},
	{"bmc_hash_keys_main",        "bmc_hash_keys",        BPF_PROG_TYPE_XDP,       0, BMC_PROG_XDP_HASH_KEYS, NULL},
	{"bmc_prepare_packet_main",   "bmc_prepare_packet",   BPF_PROG_TYPE_XDP,       0, BMC_PROG_XDP_PREPARE_PACKET, NULL},
	{"bmc_write_reply_main",      "bmc_write_reply",      BPF_PROG_TYPE_XDP,       0, BMC_PROG_XDP_WRITE_REPLY, NULL},
	{"bmc_invalidate_cache_main", "bmc_invalidate_cache", BPF_PROG_TYPE_XDP,       0, BMC_PROG_XDP_INVALIDATE_CACHE, NULL},

	{"bmc_tx_filter_main",        "bmc_tx_filter",        BPF_PROG_TYPE_SCHED_CLS, 1, -1, NULL},
	{"bmc_update_cache_main",     "bmc_update_cache",     BPF_PROG_TYPE_SCHED_CLS, 0, BMC_PROG_TC_UPDATE_CACHE, NULL},
};

static int write_stats_to_file(const char *filename, int map_fd)
{
	struct bmc_stats stats[nr_cpus];
	struct bmc_stats agg;
	__u32 key = 0;
	FILE *fp;

	memset(&agg, 0, sizeof(agg));
	assert(bpf_map_lookup_elem(map_fd, &key, stats) == 0);

	for (int i = 0; i < nr_cpus; i++) {
		agg.get_recv_count     += stats[i].get_recv_count;
		agg.set_recv_count     += stats[i].set_recv_count;
		agg.get_resp_count     += stats[i].get_resp_count;
		agg.hit_misprediction  += stats[i].hit_misprediction;
		agg.hit_count          += stats[i].hit_count;
		agg.miss_count         += stats[i].miss_count;
		agg.update_count       += stats[i].update_count;
		agg.invalidation_count += stats[i].invalidation_count;
	}

	fp = fopen(filename, "w+");
	if (!fp) {
		fprintf(stderr, "Error: failed to write stats to '%s'\n", filename);
		return -1;
	}

	fprintf(fp, "STAT get_recv_count %u\n", agg.get_recv_count);
	fprintf(fp, "STAT set_recv_count %u\n", agg.set_recv_count);
	fprintf(fp, "STAT get_resp_count %u\n", agg.get_resp_count);
	fprintf(fp, "STAT hit_misprediction %u\n", agg.hit_misprediction);
	fprintf(fp, "STAT hit_count %u\n", agg.hit_count);
	fprintf(fp, "STAT miss_count %u\n", agg.miss_count);
	fprintf(fp, "STAT update_count %u\n", agg.update_count);
	fprintf(fp, "STAT invalidation_count %u\n", agg.invalidation_count);

	fclose(fp);
	return 0;
}

static int write_stat_line(FILE *fp, int map_fd)
{
	struct bmc_stats stats[nr_cpus];
	struct bmc_stats agg;
	__u32 key = 0;

	memset(&agg, 0, sizeof(agg));
	assert(bpf_map_lookup_elem(map_fd, &key, stats) == 0);

	for (int i = 0; i < nr_cpus; i++) {
		agg.get_recv_count     += stats[i].get_recv_count;
		agg.set_recv_count     += stats[i].set_recv_count;
		agg.get_resp_count     += stats[i].get_resp_count;
		agg.hit_misprediction  += stats[i].hit_misprediction;
		agg.hit_count          += stats[i].hit_count;
		agg.miss_count         += stats[i].miss_count;
		agg.update_count       += stats[i].update_count;
		agg.invalidation_count += stats[i].invalidation_count;
	}

	fprintf(fp, "%lu,%u,%u,%u,%u,%u,%u,%u,%u\n",
		(unsigned long)time(NULL), agg.get_recv_count,
		agg.set_recv_count, agg.get_resp_count, agg.hit_misprediction,
		agg.hit_count, agg.miss_count, agg.update_count,
		agg.invalidation_count);
	fflush(fp);
	return 0;
}

static int print_bpf_verifier(enum libbpf_print_level level,
			      const char *format, va_list args)
{
	if (level == LIBBPF_DEBUG)
		return 0;
	return vfprintf(stderr, format, args);
}

int main(int argc, char *argv[])
{
	struct rlimit r = {RLIM_INFINITY, RLIM_INFINITY};
	int map_progs_xdp_fd, xdp_main_prog_fd, map_progs_tc_fd, map_progs_fd, map_stats_fd;
	struct bpf_object *obj;
	char filename[PATH_MAX];
	int err, prog_count;
	__u32 xdp_flags = XDP_FLAGS_DRV_MODE;
	int *interfaces_idx;
	int ret = 0;

	int opt;
	int stats_poll_count = 0, stats_poll_interval = 0;
	int interface_count = 0;

	while ((opt = getopt(argc, argv, "Sc:i:")) != -1) {
		switch (opt) {
		case 'S':
			xdp_flags = XDP_FLAGS_SKB_MODE;
			break;
		case 'c':
			stats_poll_count = atoi(optarg);
			break;
		case 'i':
			stats_poll_interval = atoi(optarg);
			break;
		default:
			fprintf(stderr, "Usage: %s [-S] [-c stats_count] [-i stats_interval] <interface_idx...>\n", argv[0]);
			fprintf(stderr, "\t -S: use generic XDP_FLAGS_SKB_MODE instead of DRV_MODE\n");
			exit(EXIT_FAILURE);
		}
	}

	if (stats_poll_count < 0 || stats_poll_interval < 0 ||
	    (stats_poll_count > 0) != (stats_poll_interval > 0)) {
		fprintf(stderr, "Invalid -c / -i stats polling options\n");
		exit(EXIT_FAILURE);
	}

	interface_count = argc - optind;
	if (interface_count <= 0) {
		fprintf(stderr, "Missing at least one required interface index\n");
		exit(EXIT_FAILURE);
	}

	interfaces_idx = calloc(interface_count, sizeof(int));
	if (!interfaces_idx)
		return 1;

	for (int i = 0; i < interface_count && optind < argc; optind++, i++)
		interfaces_idx[i] = atoi(argv[optind]);

	nr_cpus = libbpf_num_possible_cpus();
	snprintf(filename, sizeof(filename), "%s_kern.o", argv[0]);

	sigset_t signal_mask;
	sigemptyset(&signal_mask);
	sigaddset(&signal_mask, SIGINT);
	sigaddset(&signal_mask, SIGTERM);
	if (stats_poll_count > 0 && stats_poll_interval > 0)
		sigaddset(&signal_mask, SIGALRM);
	sigaddset(&signal_mask, SIGUSR1);

	if (setrlimit(RLIMIT_MEMLOCK, &r)) {
		perror("setrlimit failed");
		return 1;
	}
	libbpf_set_print(print_bpf_verifier);

	obj = bpf_object__open_file(filename, NULL);
	if (libbpf_get_error(obj)) {
		fprintf(stderr, "Error: bpf_object__open_file(%s) failed\n", filename);
		return 1;
	}

	prog_count = (int)(sizeof(progs) / sizeof(progs[0]));
	for (int i = 0; i < prog_count; i++) {
		progs[i].prog = bpf_object__find_program_by_name(obj, progs[i].func_name);
		if (!progs[i].prog) {
			fprintf(stderr, "Error: find_program_by_name(%s) failed\n", progs[i].func_name);
			return 1;
		}
		bpf_program__set_type(progs[i].prog, progs[i].type);
	}

	err = bpf_object__load(obj);
	if (err) {
		fprintf(stderr, "Error: bpf_object__load failed: %s\n", strerror(-err));
		return 1;
	}

	map_progs_xdp_fd = bpf_object__find_map_fd_by_name(obj, "map_progs_xdp");
	map_progs_tc_fd  = bpf_object__find_map_fd_by_name(obj, "map_progs_tc");
	map_stats_fd     = bpf_object__find_map_fd_by_name(obj, "map_stats");
	if (map_progs_xdp_fd < 0 || map_progs_tc_fd < 0 || map_stats_fd < 0) {
		fprintf(stderr, "Error: failed to locate required BPF maps\n");
		return 1;
	}

	for (int i = 0; i < prog_count; i++) {
		int prog_fd = bpf_program__fd(progs[i].prog);
		if (prog_fd < 0)
			return 1;

		if (progs[i].map_prog_idx != -1) {
			unsigned int map_prog_idx = (unsigned int)progs[i].map_prog_idx;

			map_progs_fd = (progs[i].type == BPF_PROG_TYPE_XDP) ?
				       map_progs_xdp_fd : map_progs_tc_fd;
			err = bpf_map_update_elem(map_progs_fd, &map_prog_idx, &prog_fd, 0);
			if (err) {
				fprintf(stderr, "Error: bpf_map_update_elem(%s) failed\n", progs[i].func_name);
				return 1;
			}
		}

		if (progs[i].pin) {
			snprintf(filename, sizeof(filename), "%s/%s", BPF_SYSFS_ROOT, progs[i].pin_name);
			unlink(filename);
			err = bpf_program__pin(progs[i].prog, filename);
			if (err) {
				fprintf(stderr, "Error: failed to pin '%s' to %s: %s\n",
					progs[i].pin_name, filename, strerror(-err));
				return 1;
			}
			printf("Pinned TC program to %s\n", filename);
		}
	}

	xdp_main_prog_fd = bpf_program__fd(progs[0].prog);
	for (int i = 0; i < interface_count; i++) {
		err = bmc_xdp_attach(interfaces_idx[i], xdp_main_prog_fd, xdp_flags);
		if (err < 0 && xdp_flags == XDP_FLAGS_DRV_MODE) {
			fprintf(stderr, "DRV_MODE attach failed on ifindex %d (%s), retrying SKB_MODE...\n",
				interfaces_idx[i], strerror(-err));
			xdp_flags = XDP_FLAGS_SKB_MODE;
			err = bmc_xdp_attach(interfaces_idx[i], xdp_main_prog_fd, xdp_flags);
		}
		if (err < 0) {
			fprintf(stderr, "Error: bmc_xdp_attach failed on ifindex %d: %s\n",
				interfaces_idx[i], strerror(-err));
			return 1;
		}
		printf("Attached BMC XDP program to ifindex %d (%s)\n",
		       interfaces_idx[i],
		       xdp_flags == XDP_FLAGS_DRV_MODE ? "DRV_MODE" : "SKB_MODE");
	}
	fflush(stdout);

	int sig, cur_poll_count = 0, quit = 0;
	FILE *fp = NULL;

	if (sigprocmask(SIG_BLOCK, &signal_mask, NULL) != 0)
		exit(EXIT_FAILURE);

	if (stats_poll_count > 0 && stats_poll_interval > 0) {
		fp = fopen(STATS_INTERVAL_PATH, "w+");
		if (!fp)
			return -1;
		alarm(stats_poll_interval);
	}

	while (!quit) {
		if (sigwait(&signal_mask, &sig) != 0)
			exit(EXIT_FAILURE);

		switch (sig) {
		case SIGINT:
		case SIGTERM:
			ret = write_stats_to_file(STATS_PATH, map_stats_fd);
			quit = 1;
			break;
		case SIGALRM:
			ret |= write_stat_line(fp, map_stats_fd);
			if (++cur_poll_count < stats_poll_count) {
				alarm(stats_poll_interval);
			} else {
				ret |= write_stats_to_file(STATS_PATH, map_stats_fd);
				if (fp)
					fclose(fp);
				quit = 1;
			}
			break;
		case SIGUSR1:
			ret = write_stats_to_file(STATS_PATH, map_stats_fd);
			break;
		default:
			break;
		}
	}

	for (int i = 0; i < interface_count; i++)
		bmc_xdp_detach(interfaces_idx[i], xdp_flags);

	bpf_object__close(obj);
	free(interfaces_idx);
	return ret;
}
