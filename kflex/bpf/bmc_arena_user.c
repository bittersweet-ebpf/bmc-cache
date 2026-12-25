// SPDX-License-Identifier: GPL-2.0
/*
 * Userspace loader for arena-backed UDP GET/SET offload.
 *
 * Usage: bmc_arena_user [-S] <ifindex>
 */
#define _GNU_SOURCE
#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <unistd.h>
#include <linux/bpf.h>
#include <linux/if_link.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#define TC_PIN_PATH "/sys/fs/bpf/bmc_arena_tx"
#define ARENA_PAGES 8192
#define PAGE_SIZE_4K 4096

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
	return snprintf(out, sz, "%s/bmc_arena.bpf.o", exe) < (int)sz ? 0 : -1;
}

int main(int argc, char *argv[])
{
	struct rlimit r = { RLIM_INFINITY, RLIM_INFINITY };
	struct bpf_object *obj = NULL;
	struct bpf_program *rx_prog, *tx_prog, *init_prog;
	struct bpf_map *arena_map;
	char obj_path[PATH_MAX];
	__u32 xdp_flags = XDP_FLAGS_DRV_MODE;
	int ifindex, opt, err, sig;
	int attached = 0, pinned = 0;
	sigset_t sigmask;
	struct bpf_test_run_opts opts;
	void *arena_addr = MAP_FAILED;
	size_t arena_sz = (size_t)ARENA_PAGES * PAGE_SIZE_4K;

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
		fprintf(stderr, "Failed to locate bmc_arena.bpf.o\n");
		return 1;
	}

	setrlimit(RLIMIT_MEMLOCK, &r);
	libbpf_set_print(print_libbpf);

	obj = bpf_object__open_file(obj_path, NULL);
	if (!obj) {
		fprintf(stderr, "Failed to open %s: %s\n", obj_path, strerror(errno));
		return 1;
	}

	rx_prog = bpf_object__find_program_by_name(obj, "bmc_arena_rx");
	tx_prog = bpf_object__find_program_by_name(obj, "bmc_arena_tx");
	init_prog = bpf_object__find_program_by_name(obj, "bmc_arena_init");
	if (!rx_prog || !tx_prog || !init_prog ||
	    !bpf_object__find_program_by_name(obj, "bmc_arena_set") ||
	    !bpf_object__find_program_by_name(obj, "bmc_arena_get")) {
		fprintf(stderr, "Required BPF programs not found in %s\n", obj_path);
		goto out;
	}

	bpf_program__set_type(rx_prog, BPF_PROG_TYPE_XDP);
	bpf_program__set_type(bpf_object__find_program_by_name(obj, "bmc_arena_set"),
			      BPF_PROG_TYPE_XDP);
	bpf_program__set_type(bpf_object__find_program_by_name(obj, "bmc_arena_get"),
			      BPF_PROG_TYPE_XDP);
	bpf_program__set_type(tx_prog, BPF_PROG_TYPE_SCHED_CLS);
	bpf_program__set_type(init_prog, BPF_PROG_TYPE_SYSCALL);

	arena_map = bpf_object__find_map_by_name(obj, "arena");
	if (!arena_map) {
		fprintf(stderr, "arena map not found in %s\n", obj_path);
		goto out;
	}

	arena_addr = mmap(NULL, arena_sz, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (arena_addr == MAP_FAILED) {
		fprintf(stderr, "Failed to reserve arena VA: %s\n", strerror(errno));
		goto out;
	}
	err = bpf_map__set_map_extra(arena_map, (unsigned long)arena_addr);
	if (err) {
		fprintf(stderr, "Failed to set arena map_extra: %s\n", strerror(-err));
		goto out;
	}

	err = bpf_object__load(obj);
	if (err) {
		fprintf(stderr, "bpf_object__load failed: %s\n", strerror(-err));
		goto out;
	}

	if (mmap(arena_addr, arena_sz, PROT_READ | PROT_WRITE,
		 MAP_SHARED | MAP_FIXED, bpf_map__fd(arena_map), 0) == MAP_FAILED) {
		fprintf(stderr, "Failed to mmap arena: %s\n", strerror(errno));
		goto out;
	}

	{
		struct bpf_map *prog_map = bpf_object__find_map_by_name(obj, "xdp_progs");
		struct bpf_program *set_prog = bpf_object__find_program_by_name(obj, "bmc_arena_set");
		struct bpf_program *get_prog = bpf_object__find_program_by_name(obj, "bmc_arena_get");
		__u32 k0 = 0, k1 = 1;
		int set_fd, get_fd;

		if (!prog_map || !set_prog || !get_prog) {
			fprintf(stderr, "XDP tail-call programs/maps missing\n");
			goto out;
		}
		set_fd = bpf_program__fd(set_prog);
		get_fd = bpf_program__fd(get_prog);
		if (bpf_map_update_elem(bpf_map__fd(prog_map), &k0, &set_fd, BPF_ANY) ||
		    bpf_map_update_elem(bpf_map__fd(prog_map), &k1, &get_fd, BPF_ANY)) {
			fprintf(stderr, "Failed to populate XDP tail-call map\n");
			goto out;
		}
	}

	memset(&opts, 0, sizeof(opts));
	opts.sz = sizeof(opts);
	err = bpf_prog_test_run_opts(bpf_program__fd(init_prog), &opts);
	if (err || opts.retval) {
		fprintf(stderr, "arena init failed: err=%d retval=%u\n",
			err, opts.retval);
		goto out;
	}
	printf("Initialized BPF arena cache\n");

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
	printf("Attached bmc_arena XDP program to ifindex %d (%s)\n",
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
	if (arena_addr != MAP_FAILED)
		munmap(arena_addr, arena_sz);
	return attached ? 0 : 1;
}
