/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Aegean-BMC 4-way set-associative lockless-read UDP cache backed by
 * aegean_mem_acquire() (persistent across plugin reloads).
 */
#ifndef _AEGEAN_BMC_CACHE_H_
#define _AEGEAN_BMC_CACHE_H_

#include <linux/compiler.h>
#include <linux/percpu.h>
#include <linux/seqlock.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/types.h>

#define BMC_BUCKET_BITS		16
#define BMC_BUCKETS		(1U << BMC_BUCKET_BITS) /* 65,536 x 4 = 262,144 slots */
#define BMC_BUCKET_MASK		(BMC_BUCKETS - 1)
#define BMC_WAYS		4

#define BMC_MAX_KEY		250
#define BMC_MAX_VAL_BYTES	1000
#define BMC_MAX_ENTRY_DATA	1360	/* "VALUE <key> <flags> <bytes>\r\n<val>\r\n" */

#define BMC_MEM_NAME		"bmc_cache_udp"
#define BMC_LAYOUT_VER		1U

#define BMC_FNV_OFFSET_32	2166136261U
#define BMC_FNV_PRIME_32	16777619U

struct bmc_entry {
	seqcount_t seq;
	u32        hash;
	u16        key_len;
	u16        data_len;
	u8         valid;
	char       key[BMC_MAX_KEY];
	char       data[BMC_MAX_ENTRY_DATA];
};

/*
 * Hot tag metadata for all 4 ways packed into a single 64-byte cache line
 * at the start of each bucket so tag probing costs 1 cache-line fetch.
 */
struct bmc_bucket {
	u32              tag_hash[BMC_WAYS];    /* 16 B */
	u16              tag_klen[BMC_WAYS];    /*  8 B */
	u16              tag_dlen[BMC_WAYS];    /*  8 B */
	u8               tag_valid[BMC_WAYS];   /*  4 B */
	u8               clock_hand;            /*  1 B */
	spinlock_t       write_lock;            /*  4 B */
	struct bmc_entry ways[BMC_WAYS];
};

struct bmc_table {
	u64               magic;
	u64               reload_count;
	struct bmc_bucket buckets[BMC_BUCKETS];
};

#define BMC_TABLE_MAGIC		0xAE6EA4B4C0D90001ULL

struct bmc_pcpu_stats {
	u64 get_recv_count;
	u64 set_recv_count;
	u64 set_offload_count;
	u64 get_resp_count;
	u64 hit_count;
	u64 miss_count;
	u64 update_count;
	u64 invalidation_count;
};

static inline u32 bmc_fnv1a_32(const char *data, size_t len)
{
	u32 h = BMC_FNV_OFFSET_32;
	size_t i;

	for (i = 0; i < len; i++) {
		h ^= (u8)data[i];
		h *= BMC_FNV_PRIME_32;
	}
	return h;
}

static inline void bmc_table_init_fresh(struct bmc_table *tbl)
{
	u32 i, w;

	tbl->magic = BMC_TABLE_MAGIC;
	tbl->reload_count = 1;
	for (i = 0; i < BMC_BUCKETS; i++) {
		struct bmc_bucket *b = &tbl->buckets[i];

		spin_lock_init(&b->write_lock);
		b->clock_hand = 0;
		for (w = 0; w < BMC_WAYS; w++) {
			b->tag_hash[w] = 0;
			b->tag_klen[w] = 0;
			b->tag_dlen[w] = 0;
			b->tag_valid[w] = 0;
			seqcount_init(&b->ways[w].seq);
			b->ways[w].valid = 0;
		}
	}
}

/*
 * Fast 1-cache-line tag probe: returns candidate way index [0..BMC_WAYS-1]
 * and expected data_len, or -1 on miss.
 */
static inline int bmc_cache_probe_way(const struct bmc_bucket *b,
				      u32 hash, u16 key_len, u16 *out_dlen)
{
	int w;

	for (w = 0; w < BMC_WAYS; w++) {
		if (READ_ONCE(b->tag_valid[w]) &&
		    READ_ONCE(b->tag_hash[w]) == hash &&
		    READ_ONCE(b->tag_klen[w]) == key_len) {
			*out_dlen = READ_ONCE(b->tag_dlen[w]);
			return w;
		}
	}
	return -1;
}

/* Lockless optimistic seqcount read of a candidate entry into dst. */
static inline int bmc_entry_read(const struct bmc_entry *e,
				 const char *key, u16 key_len, u32 hash,
				 char *dst, size_t dst_cap,
				 u16 expected_len, size_t *out_len)
{
	unsigned int seq;
	int hit;
	u16 dlen = 0;

	do {
		seq = read_seqcount_begin(&e->seq);
		hit = 0;
		if (likely(READ_ONCE(e->valid) &&
			   READ_ONCE(e->hash) == hash &&
			   READ_ONCE(e->key_len) == key_len &&
			   memcmp(e->key, key, key_len) == 0)) {
			dlen = READ_ONCE(e->data_len);
			if (unlikely(expected_len && dlen != expected_len)) {
				if (!read_seqcount_retry(&e->seq, seq))
					return 0;
				continue;
			}
			if (likely(dlen > 0 && dlen <= BMC_MAX_ENTRY_DATA &&
				   dlen <= dst_cap)) {
				memcpy(dst, e->data, dlen);
				hit = 1;
			}
		}
	} while (unlikely(read_seqcount_retry(&e->seq, seq)));

	if (likely(hit)) {
		*out_len = dlen;
		return 1;
	}
	return 0;
}

static inline int bmc_cache_lookup(struct bmc_table *tbl,
				   const char *key, u16 key_len, u32 hash,
				   char *dst, size_t dst_cap, size_t *out_len)
{
	struct bmc_bucket *b;
	int w;

	if (unlikely(!tbl || key_len == 0 || key_len > BMC_MAX_KEY))
		return 0;

	b = &tbl->buckets[hash & BMC_BUCKET_MASK];

	for (w = 0; w < BMC_WAYS; w++) {
		if (!READ_ONCE(b->tag_valid[w]) ||
		    READ_ONCE(b->tag_hash[w]) != hash ||
		    READ_ONCE(b->tag_klen[w]) != key_len)
			continue;

		if (bmc_entry_read(&b->ways[w], key, key_len, hash,
				   dst, dst_cap, 0, out_len))
			return 1;
	}
	return 0;
}

/* Insert or update pre-formatted "VALUE <k> <flags> <bytes>\r\n<val>\r\n". */
static inline int bmc_cache_upsert(struct bmc_table *tbl,
				   const char *key, u16 key_len, u32 hash,
				   const char *data, size_t data_len)
{
	struct bmc_bucket *b;
	struct bmc_entry *target;
	int w, target_idx = -1, empty_idx = -1;

	if (unlikely(!tbl || key_len == 0 || key_len > BMC_MAX_KEY ||
		     data_len == 0 || data_len > BMC_MAX_ENTRY_DATA))
		return 0;

	b = &tbl->buckets[hash & BMC_BUCKET_MASK];
	spin_lock_bh(&b->write_lock);

	for (w = 0; w < BMC_WAYS; w++) {
		struct bmc_entry *e = &b->ways[w];

		if (e->valid && e->hash == hash && e->key_len == key_len &&
		    memcmp(e->key, key, key_len) == 0) {
			target_idx = w;
			break;
		}
		if (!e->valid && empty_idx < 0)
			empty_idx = w;
	}

	if (target_idx < 0) {
		if (empty_idx >= 0) {
			target_idx = empty_idx;
		} else {
			u8 victim = b->clock_hand & (BMC_WAYS - 1);

			b->clock_hand = (u8)((victim + 1) & (BMC_WAYS - 1));
			target_idx = (int)victim;
		}
	}

	target = &b->ways[target_idx];

	write_seqcount_begin(&target->seq);
	target->hash = hash;
	target->key_len = key_len;
	target->data_len = (u16)data_len;
	memcpy(target->key, key, key_len);
	memcpy(target->data, data, data_len);
	WRITE_ONCE(target->valid, 1);

	WRITE_ONCE(b->tag_hash[target_idx], hash);
	WRITE_ONCE(b->tag_klen[target_idx], key_len);
	WRITE_ONCE(b->tag_dlen[target_idx], (u16)data_len);
	WRITE_ONCE(b->tag_valid[target_idx], 1);
	write_seqcount_end(&target->seq);

	spin_unlock_bh(&b->write_lock);
	return 1;
}

static inline int bmc_cache_invalidate(struct bmc_table *tbl,
				       const char *key, u16 key_len, u32 hash)
{
	struct bmc_bucket *b;
	int w, found = 0;

	if (unlikely(!tbl || key_len == 0 || key_len > BMC_MAX_KEY))
		return 0;

	b = &tbl->buckets[hash & BMC_BUCKET_MASK];
	spin_lock_bh(&b->write_lock);

	for (w = 0; w < BMC_WAYS; w++) {
		struct bmc_entry *e = &b->ways[w];

		if (e->valid && e->hash == hash && e->key_len == key_len &&
		    memcmp(e->key, key, key_len) == 0) {
			write_seqcount_begin(&e->seq);
			WRITE_ONCE(b->tag_valid[w], 0);
			WRITE_ONCE(e->valid, 0);
			write_seqcount_end(&e->seq);
			found = 1;
			break;
		}
	}

	spin_unlock_bh(&b->write_lock);
	return found;
}

#endif /* _AEGEAN_BMC_CACHE_H_ */
