/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Checks that a policy replacement is atomic, across replaceables: the old
 * and the new policy share this map, pinned in /sys/fs/bpf, of the tasks
 * that have run a replacement of the new policy. Once a task has, it must
 * not run one of the old policy's, of any replaceable.
 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, u32);
	__type(value, u8);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} swap_seen_new SEC(".maps");

/* In the new policy's replacements. */
static __always_inline void swap_new_ran(void)
{
	u32 tid = bpf_get_current_pid_tgid();
	u8 one = 1;

	bpf_map_update_elem(&swap_seen_new, &tid, &one, BPF_ANY);
}

/* In the old policy's replacements: whether this task ran the new one's. */
static __always_inline bool swap_after_new(void)
{
	u32 tid = bpf_get_current_pid_tgid();

	return bpf_map_lookup_elem(&swap_seen_new, &tid);
}
