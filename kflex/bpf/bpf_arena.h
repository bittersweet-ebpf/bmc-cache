/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _BMC_KFLEX_BPF_ARENA_H
#define _BMC_KFLEX_BPF_ARENA_H

/* clang 17 does not emit addr_space_cast; use the upstream asm fallback. */
#define BPF_ARENA_FORCE_ASM
#define __arena __attribute__((btf_type_tag("arena")))
#define __arena_global __attribute__((address_space(1)))

#ifndef bpf_addr_space_cast
#define bpf_addr_space_cast(var, dst_as, src_as)                               \
	asm volatile(".byte 0xBF;                                              \
		     .ifc %[reg], r0;                                          \
		     .byte 0x00;                                               \
		     .endif;                                                   \
		     .ifc %[reg], r1;                                          \
		     .byte 0x11;                                               \
		     .endif;                                                   \
		     .ifc %[reg], r2;                                          \
		     .byte 0x22;                                               \
		     .endif;                                                   \
		     .ifc %[reg], r3;                                          \
		     .byte 0x33;                                               \
		     .endif;                                                   \
		     .ifc %[reg], r4;                                          \
		     .byte 0x44;                                               \
		     .endif;                                                   \
		     .ifc %[reg], r5;                                          \
		     .byte 0x55;                                               \
		     .endif;                                                   \
		     .ifc %[reg], r6;                                          \
		     .byte 0x66;                                               \
		     .endif;                                                   \
		     .ifc %[reg], r7;                                          \
		     .byte 0x77;                                               \
		     .endif;                                                   \
		     .ifc %[reg], r8;                                          \
		     .byte 0x88;                                               \
		     .endif;                                                   \
		     .ifc %[reg], r9;                                          \
		     .byte 0x99;                                               \
		     .endif;                                                   \
		     .short %[off];                                            \
		     .long %[as]"                                              \
		     : [reg] "+r"(var)                                         \
		     : [off] "i"(1),                                           \
		       [as] "i"(((dst_as) << 16) | (src_as)));
#endif

#define cast_kern(ptr) bpf_addr_space_cast(ptr, 0, 1)
#define cast_user(ptr) bpf_addr_space_cast(ptr, 1, 0)

void __arena *bpf_arena_alloc_pages(void *map, void __arena *addr, __u32 page_cnt,
				    int node_id, __u64 flags) __ksym __weak;

#endif /* _BMC_KFLEX_BPF_ARENA_H */
