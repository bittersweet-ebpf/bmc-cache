// SPDX-License-Identifier: GPL-2.0
/*
 * Userspace libbpf loader for eBPF+kfunc BMC (Option A).
 *
 * Usage: bmc_kfunc_user [-S] <ifindex>
 *   - Loads bmc_kfunc.bpf.o (requires bmc_kfunc.ko already insmod'd)
 *   - Pins TC egress program to /sys/fs/bpf/bmc_kfunc_tx
 *   - Attaches XDP program to <ifindex> (DRV_MODE by default, -S for SKB_MODE)
 *   - Detaches and cleans up cleanly on SIGINT/SIGTERM
 */
#define _GNU_SOURCE
#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <unistd.h>
#include <linux/bpf.h>
#include <linux/if_link.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#define TC_PIN_PATH "/sys/fs/bpf/bmc_kfunc_tx"

static int print_libbpf(enum libbpf_print_level level,
			const char *format, va_list args)
{
	if (level == LIBBPF_DEBUG)
		return 0;
	return vfprintf(stderr, format, args);
}

static int resolve_bpf_obj(char *out, size_t sz)
{
	char exe[PATH_MAX];
	ssize_t n = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
	char *slash;

	if (n < 0)
		return -1;
	exe[n] = '\0';
	slash = strrchr(exe, '/');
	if (!slash)
		return -1;
	*slash = '\0';
	return snprintf(out, sz, "%s/bmc_kfunc.bpf.o", exe) < (int)sz ? 0 : -1;
}

int main(int argc, char *argv[])
{
	struct rlimit r = { RLIM_INFINITY, RLIM_INFINITY };
	struct bpf_object *obj = NULL;
	struct bpf_program *rx_prog, *tx_prog;
	char obj_path[PATH_MAX];
	__u32 xdp_flags = XDP_FLAGS_DRV_MODE;
	int ifindex, opt, err, sig;
	int attached = 0, pinned = 0;
	sigset_t sigmask;

	while ((opt = getopt(argc, argv, "S")) != -1) {
		switch (opt) {
		case 'S':
			xdp_flags = XDP_FLAGS_SKB_MODE;
			break;
		default:
			fprintf(stderr, "Usage: %s [-S] <ifindex>\n", argv[0]);
			return 1;
		}
	}

	if (optind >= argc) {
		fprintf(stderr, "Usage: %s [-S] <ifindex>\n", argv[0]);
		return 1;
	}

	ifindex = atoi(argv[optind]);
	if (ifindex <= 0) {
		fprintf(stderr, "Invalid ifindex: %s\n", argv[optind]);
		return 1;
	}

	if (resolve_bpf_obj(obj_path, sizeof(obj_path)) != 0) {
		fprintf(stderr, "Failed to locate bmc_kfunc.bpf.o\n");
		return 1;
	}

	setrlimit(RLIMIT_MEMLOCK, &r);
	libbpf_set_print(print_libbpf);

	obj = bpf_object__open_file(obj_path, NULL);
	if (!obj) {
		fprintf(stderr, "Failed to open %s: %s\n", obj_path, strerror(errno));
		return 1;
	}

	rx_prog = bpf_object__find_program_by_name(obj, "bmc_kfunc_rx_main");
	tx_prog = bpf_object__find_program_by_name(obj, "bmc_kfunc_tx_main");
	if (!rx_prog || !tx_prog) {
		fprintf(stderr, "Required BPF programs not found in %s\n", obj_path);
		goto out;
	}

	bpf_program__set_type(rx_prog, BPF_PROG_TYPE_XDP);
	bpf_program__set_type(tx_prog, BPF_PROG_TYPE_SCHED_CLS);

	err = bpf_object__load(obj);
	if (err) {
		fprintf(stderr, "bpf_object__load failed (%s); is bmc_kfunc.ko loaded?\n",
			strerror(-err));
		goto out;
	}

	unlink(TC_PIN_PATH);
	err = bpf_program__pin(tx_prog, TC_PIN_PATH);
	if (err) {
		fprintf(stderr, "Failed to pin TC program to %s: %s\n",
			TC_PIN_PATH, strerror(-err));
		goto out;
	}
	pinned = 1;
	printf("Pinned TC program to %s\n", TC_PIN_PATH);

	err = bpf_xdp_attach(ifindex, bpf_program__fd(rx_prog), xdp_flags, NULL);
	if (err < 0 && xdp_flags == XDP_FLAGS_DRV_MODE) {
		fprintf(stderr, "DRV_MODE attach failed on ifindex %d (%s), retrying SKB_MODE...\n",
			ifindex, strerror(-err));
		xdp_flags = XDP_FLAGS_SKB_MODE;
		err = bpf_xdp_attach(ifindex, bpf_program__fd(rx_prog), xdp_flags, NULL);
	}
	if (err < 0) {
		fprintf(stderr, "bpf_xdp_attach failed on ifindex %d: %s\n",
			ifindex, strerror(-err));
		goto out;
	}
	attached = 1;
	printf("Attached bmc_kfunc XDP program to ifindex %d (%s)\n",
	       ifindex, xdp_flags == XDP_FLAGS_DRV_MODE ? "DRV_MODE" : "SKB_MODE");
	fflush(stdout);

	sigemptyset(&sigmask);
	sigaddset(&sigmask, SIGINT);
	sigaddset(&sigmask, SIGTERM);
	if (sigprocmask(SIG_BLOCK, &sigmask, NULL) != 0)
		goto out;

	sigwait(&sigmask, &sig);

out:
	if (attached)
		bpf_xdp_detach(ifindex, xdp_flags, NULL);
	if (pinned)
		unlink(TC_PIN_PATH);
	if (obj)
		bpf_object__close(obj);
	return attached ? 0 : 1;
}
