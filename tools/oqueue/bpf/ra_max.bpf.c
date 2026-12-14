// SPDX-License-Identifier: GPL-2.0
/*
 * A replacement of ractl_max_pages, which only the ra-max livepatch
 * (tools/oqueue/livepatch/ra-max.patch) makes replaceable. Its struct_ops
 * type and its default's kfunc are in the livepatch's BTF, not vmlinux's,
 * so the type is declared here; libbpf finds both in the module's BTF.
 * It calls the default and caps the result at RA_MAX_CAP pages.
 */
#include "common.bpf.h"

#define RA_MAX_CAP	8

struct oqueue_replacement_ractl_max_pages {
	unsigned long (*replace)(struct readahead_control *ractl,
				 unsigned long req_size);
	struct oqueue_replaceable *replaceable;
	char policy[32];
};

extern unsigned long
oqueue_replaceable_ractl_max_pages(struct readahead_control *ractl,
				  unsigned long req_size) __ksym;

u64 nr_calls, nr_capped, max_default;

SEC("struct_ops/ra_max")
unsigned long BPF_PROG(ra_max, struct readahead_control *ractl,
		       unsigned long req_size)
{
	unsigned long d = oqueue_replaceable_ractl_max_pages(ractl, req_size);

	__sync_fetch_and_add(&nr_calls, 1);
	if (d > max_default)
		max_default = d;
	if (d <= RA_MAX_CAP)
		return d;
	__sync_fetch_and_add(&nr_capped, 1);
	return RA_MAX_CAP;
}

SEC(".struct_ops.link")
struct oqueue_replacement_ractl_max_pages ra_max_ops = {
	.replace = (void *)ra_max,
};
