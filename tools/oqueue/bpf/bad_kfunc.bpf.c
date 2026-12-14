// SPDX-License-Identifier: GPL-2.0
/*
 * Must fail to load: a replacement of ra_window may not fall through to
 * another replaceable's default.
 */
#include "common.bpf.h"

extern unsigned long
oqueue_replaceable_get_init_ra_size(unsigned long size, unsigned long max) __ksym;

SEC("struct_ops/bad")
unsigned long BPF_PROG(bad, struct readahead_control *ractl,
		       unsigned long req_count, unsigned long proposed,
		       unsigned long max_pages, bool async)
{
	return oqueue_replaceable_get_init_ra_size(req_count, max_pages);
}

SEC(".struct_ops.link")
struct oqueue_replacement_ra_window bad_ops = {
	.replace = (void *)bad,
};
