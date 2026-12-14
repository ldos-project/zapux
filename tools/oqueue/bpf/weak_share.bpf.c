// SPDX-License-Identifier: GPL-2.0
/*
 * A weak observer as a handle that other attachments read: struct
 * oqueue_bpf_weak_observer "wk_shared", of no policy, keeps the global
 * history of vfs_read()'s calls, with timestamps, while its map is
 * attached.
 *
 * A replacement of ra_window, of no policy, reads it inline, with bounded
 * work: on each call, the four most recent calls with
 * bpf_oqueue_weak_recent() (without moving the cursor), and the next one
 * with bpf_oqueue_weak_next(). It decides Linux's window, unchanged.
 *
 * With -DWK_READER, only a thread of no policy that reads the handle of
 * the map above, which another object attached, every 10 ms: the same
 * observer read by two attachments, through one cursor. Once that map is
 * gone, bpf_oqueue_weak_next() returns -ENOENT.
 *
 * With -DWK_BAD, a replacement that calls bpf_oqueue_thread_should_stop(),
 * which only a thread's programs may: the verifier refuses it.
 */
#include "common.bpf.h"
#include "weak.bpf.h"

static const char weak_name[] = "wk_shared";

u32 handle;
u64 calls, recent, recent_calls, next, stamped, gone, busy, lost, runs;

static __always_inline int find(void)
{
	int n;

	if (handle)
		return 0;
	n = bpf_oqueue_weak_find(weak_name);
	if (n < 0)
		return n;
	handle = n;
	return 0;
}

#if defined(WK_READER)

SEC("struct_ops.s/wk_read")
int BPF_PROG(wk_read)
{
	struct oqueue_fn_entry e = {};
	int i, n;

	__sync_fetch_and_add(&runs, 1);
	if (find()) {
		gone++;
		return 10;
	}
	for (i = 0; i < 128; i++) {
		n = bpf_oqueue_weak_next(handle, &e, sizeof(e));
		if (n == -ENOENT) {
			gone++;
			handle = 0;
		}
		if (n == -EBUSY)
			busy++;
		if (n <= 0)
			break;
		next++;
	}
	return 10;
}

SEC(".struct_ops.link")
struct oqueue_bpf_thread wk_reader = {
	.run = (void *)wk_read,
	.name = "wk_reader",
};

#else

#define RECENT	4

struct recent_buf {
	struct oqueue_fn_entry e[RECENT];
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, struct recent_buf);
} bufs SEC(".maps");

SEC("struct_ops/wk_ra")
unsigned long BPF_PROG(wk_ra, struct readahead_control *ractl,
		       unsigned long req_count, unsigned long proposed,
		       unsigned long max_pages, bool async)
{
	struct recent_buf *b;
	u32 zero = 0;
	int n;
	s64 l;

	__sync_fetch_and_add(&calls, 1);
#ifdef WK_BAD
	if (bpf_oqueue_thread_should_stop())
		return proposed;
#endif
	b = bpf_map_lookup_elem(&bufs, &zero);
	if (!b || find())
		return proposed;
	n = bpf_oqueue_weak_recent(handle, b, sizeof(*b), sizeof(b->e[0]));
	if (n > 0) {
		__sync_fetch_and_add(&recent_calls, 1);
		__sync_fetch_and_add(&recent, n);
		if (b->e[0].ts)
			__sync_fetch_and_add(&stamped, 1);
	}
	n = bpf_oqueue_weak_next(handle, &b->e[0], sizeof(b->e[0]));
	if (n > 0)
		__sync_fetch_and_add(&next, 1);
	else if (n == -EBUSY)
		__sync_fetch_and_add(&busy, 1);
	else if (n == -ENOENT)
		handle = 0;
	l = bpf_oqueue_weak_lost(handle);
	if (l >= 0)
		lost = l;
	return proposed;
}

SEC(".struct_ops.link")
struct oqueue_bpf_weak_observer wk_shared = {
	.name = "wk_shared",
	.path = "fn.vfs_read.entry",
	.mode = OQUEUE_WEAK_GLOBAL | OQUEUE_OBSERVER_TIMESTAMPS,
};

SEC(".struct_ops.link")
struct oqueue_replacement_ra_window wk_ra_ops = {
	.replace = (void *)wk_ra,
};

#endif
