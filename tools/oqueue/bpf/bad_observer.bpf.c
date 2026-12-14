// SPDX-License-Identifier: GPL-2.0
/* Each variant must fail to load or attach; no silent mode fallback. */
#include "common.bpf.h"

#if OBSERVER_BAD_CASE != 3
#if OBSERVER_BAD_CASE == 0 || OBSERVER_BAD_CASE == 4
SEC("struct_ops.s/bad_observer_elem")
#else
SEC("struct_ops/bad_observer_elem")
#endif
void BPF_PROG(bad_observer_elem, const void *elem, u32 size)
{
}
#endif

#if OBSERVER_BAD_CASE == 2 || OBSERVER_BAD_CASE == 3
SEC("struct_ops/bad_observer_entry")
void BPF_PROG(bad_observer_entry, const struct oqueue_fn_entry *entry)
{
}
#endif

SEC(".struct_ops.link")
struct oqueue_bpf_observer bad_observer = {
	.path = "samples.oqueue.ticks",
#if OBSERVER_BAD_CASE == 0
	/* A sleepable member cannot be selected in default-inline mode. */
	.elem_sleepable = (void *)bad_observer_elem,
#elif OBSERVER_BAD_CASE == 1
	.elem = (void *)bad_observer_elem,
	.mode = 2,
#elif OBSERVER_BAD_CASE == 2
	/* Multiple callback shapes are invalid, even if one fits the queue. */
	.entry = (void *)bad_observer_entry,
	.elem = (void *)bad_observer_elem,
	.mode = OQUEUE_OBSERVER_DEFERRED,
#elif OBSERVER_BAD_CASE == 3
	/* An entry callback does not match an ordinary element queue. */
	.entry = (void *)bad_observer_entry,
	.mode = OQUEUE_OBSERVER_DEFERRED,
#elif OBSERVER_BAD_CASE == 4
	/* Deferred mode does not make the ordinary member sleepable. */
	.elem = (void *)bad_observer_elem,
	.mode = OQUEUE_OBSERVER_DEFERRED,
#else
#error Unknown OBSERVER_BAD_CASE
#endif
};
