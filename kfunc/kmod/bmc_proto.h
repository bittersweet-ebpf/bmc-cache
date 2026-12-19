/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Bounded Memcached ASCII protocol helpers for Aegean-BMC.
 */
#ifndef _AEGEAN_BMC_PROTO_H_
#define _AEGEAN_BMC_PROTO_H_

#include <linux/kernel.h>
#include <linux/string.h>
#include <linux/types.h>

#include "bmc_cache.h"

struct mc_udp_hdr {
	__be16 req_id;
	__be16 seq_num;
	__be16 num_dgram;
	__be16 unused;
} __packed;

static inline ssize_t mc_find_crlf(const char *buf, size_t len)
{
	size_t i;

	if (len < 2)
		return -1;
	for (i = 0; i + 1 < len; i++) {
		if (buf[i] == '\r' && buf[i + 1] == '\n')
			return (ssize_t)i;
	}
	return -1;
}

static inline int mc_parse_u32(const char *buf, size_t end,
			       size_t *pos_out, u32 *val_out)
{
	size_t p = *pos_out;
	u64 acc = 0;
	bool any = false;

	while (p < end && buf[p] == ' ')
		p++;
	while (p < end && buf[p] >= '0' && buf[p] <= '9') {
		any = true;
		acc = acc * 10 + (u64)(buf[p] - '0');
		if (acc > 0xFFFFFFFFULL)
			return -1;
		p++;
	}
	if (!any)
		return -1;
	*pos_out = p;
	*val_out = (u32)acc;
	return 0;
}

static inline int mc_parse_token(const char *buf, size_t end, size_t *pos_out,
				 const char **tok_out, size_t *tok_len_out)
{
	size_t p = *pos_out;
	size_t start;

	while (p < end && buf[p] == ' ')
		p++;
	start = p;
	while (p < end && buf[p] != ' ' && buf[p] != '\r' && buf[p] != '\n')
		p++;
	if (p == start)
		return -1;
	*tok_out = buf + start;
	*tok_len_out = p - start;
	*pos_out = p;
	return 0;
}

/*
 * Parse and cache all complete "VALUE <key> <flags> <bytes>\r\n<val>\r\n"
 * blocks inside a UDP Memcached response payload.
 */
static inline int mc_scan_and_fill_values(struct bmc_table *tbl,
					  const char *buf, size_t len)
{
	size_t pos = 0;
	int filled = 0;

	while (pos + 8 <= len) {
		ssize_t crlf;
		size_t cur, key_len, block_end;
		const char *key;
		u32 flags, vbytes, hash;

		if (memcmp(buf + pos, "VALUE ", 6) != 0) {
			crlf = mc_find_crlf(buf + pos, len - pos);
			if (crlf < 0)
				break;
			pos += (size_t)crlf + 2;
			continue;
		}

		crlf = mc_find_crlf(buf + pos, len - pos);
		if (crlf < 0)
			break;

		cur = pos + 6;
		if (mc_parse_token(buf, pos + (size_t)crlf, &cur, &key, &key_len) < 0)
			break;
		if (mc_parse_u32(buf, pos + (size_t)crlf, &cur, &flags) < 0)
			break;
		if (mc_parse_u32(buf, pos + (size_t)crlf, &cur, &vbytes) < 0)
			break;

		block_end = pos + (size_t)crlf + 2 + (size_t)vbytes + 2;
		if (block_end > len)
			break;
		if (buf[block_end - 2] != '\r' || buf[block_end - 1] != '\n')
			break;

		if (key_len <= BMC_MAX_KEY && vbytes <= BMC_MAX_VAL_BYTES) {
			size_t block_len = block_end - pos;

			hash = bmc_fnv1a_32(key, key_len);
			if (bmc_cache_upsert(tbl, key, (u16)key_len,
					     hash, buf + pos, block_len))
				filled++;
		}
		pos = block_end;
	}

	return filled;
}

static inline size_t mc_u32_to_str(char *dst, u32 v)
{
	char tmp[12];
	size_t n = 0, i;

	if (v == 0) {
		dst[0] = '0';
		return 1;
	}
	while (v > 0) {
		tmp[n++] = (char)('0' + (v % 10));
		v /= 10;
	}
	for (i = 0; i < n; i++)
		dst[i] = tmp[n - 1 - i];
	return n;
}

/*
 * Fast zero-vsnprintf formatter for "VALUE <key> <flags> <bytes>\r\n<val>\r\n".
 * Returns formatted byte length, or 0 if it does not fit in out_cap.
 */
static inline size_t mc_format_value_entry(char *out, size_t out_cap,
					   const char *key, size_t key_len,
					   u32 flags, const char *val,
					   size_t val_len)
{
	size_t pos = 0;

	if (unlikely(key_len == 0 || key_len > BMC_MAX_KEY ||
		     val_len > BMC_MAX_VAL_BYTES))
		return 0;
	if (unlikely(6 + key_len + 1 + 10 + 1 + 10 + 2 + val_len + 2 > out_cap))
		return 0;

	memcpy(out, "VALUE ", 6);
	pos = 6;
	memcpy(out + pos, key, key_len);
	pos += key_len;
	out[pos++] = ' ';
	pos += mc_u32_to_str(out + pos, flags);
	out[pos++] = ' ';
	pos += mc_u32_to_str(out + pos, (u32)val_len);
	out[pos++] = '\r';
	out[pos++] = '\n';
	memcpy(out + pos, val, val_len);
	pos += val_len;
	out[pos++] = '\r';
	out[pos++] = '\n';
	return pos;
}

#endif /* _AEGEAN_BMC_PROTO_H_ */
