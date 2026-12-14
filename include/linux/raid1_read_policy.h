/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Pluggable read selection for md RAID-1, observable through OQueues.
 *
 * A read policy chooses which mirror serves each read. Policies register
 * from modules, and the md parameter raid1.read_policy (also writable at
 * /sys/module/raid1/parameters/read_policy) names the one an array uses
 * when it starts. Built in are "linux", md's own read_balance(), and
 * "roundrobin".
 *
 * Every member of a running array has a completion OQueue,
 * "md.<array>.member<N>.completion" (md/<array>/member<N>/completion in
 * oqueuefs), producing a struct raid1_completion each time a read or write
 * on that member finishes. It always keeps a history, so a policy can look
 * at a member's most recent completions with oqueue_weak_observe_recent().
 *
 * Every read choice is also the replaceable function raid1_read_select
 * (<linux/oqueue_replace.h>), whose default calls the array's policy, or
 * returns -1 for "linux". Observers see every choice and its result in
 * fn/oqueue_replaceable_raid1_read_select/{entry,exit}, and a replacement can
 * take over the reads of every array, falling through to each array's
 * policy with oqueue_replaceable_raid1_read_select(). A replacement is global
 * and holds no per-array state, so policies chosen per array remain
 * registered policies.
 *
 * This is the Linux counterpart of the Asterinas RAID-1 SelectionPolicy
 * and its per-member bio_completion OQueues.
 */
#ifndef _LINUX_RAID1_READ_POLICY_H
#define _LINUX_RAID1_READ_POLICY_H

#include <linux/list.h>
#include <linux/oqueue_replace.h>
#include <linux/types.h>

struct module;
struct oqueue;

/* The most candidates a read can have (mirrors and their replacements). */
#define RAID1_POLICY_MAX_CANDIDATES	16

/* Element of a member's completion OQueue. */
struct raid1_completion {
	/* When it completed, CLOCK_MONOTONIC. */
	u64	ts_ns;
	/* The member's service time: from issuing to it until completion. */
	u64	latency_ns;
	/*
	 * From the RAID request's arrival until this completion, so it also
	 * includes time queued in md before being issued to the member.
	 */
	u64	raid_latency_ns;
	/* Pages, and requests, in flight on the member when this completed. */
	u32	outstanding_pages;
	u32	queue_len;
	u32	request_size_pages;
	/* The member's mirror index. */
	u32	device_id;
	bool	is_read;
};

/* An array using a policy, as passed to raid1_read_policy::attach(). */
struct raid1_policy_array {
	/* The array's name, e.g. "md0". */
	const char	*name;
	/* Mirror indices run from 0 to nr_disks - 1. */
	int		nr_disks;
	/*
	 * completions[i] is member i's completion OQueue. Read them with
	 * oqueue_weak_observe_recent(); they live as long as the array.
	 */
	struct oqueue	**completions;
};

/* A read to place. */
struct raid1_read_request {
	/* Start and length of the read, in 512-byte sectors. */
	sector_t	sector;
	unsigned int	sectors;
	/* The mirror indices that can serve it; never empty. */
	unsigned int	nr_candidates;
	int		candidates[RAID1_POLICY_MAX_CANDIDATES];
};

struct raid1_read_policy {
	/* What raid1.read_policy selects this policy by. */
	const char	*name;
	struct module	*owner;
	/*
	 * Called when an array using this policy starts. Returns the private
	 * pointer passed to select() and detach(), NULL, or an ERR_PTR to
	 * refuse to start the array. May sleep.
	 */
	void		*(*attach)(const struct raid1_policy_array *array);
	/* Called when the array stops. May sleep. Optional. */
	void		(*detach)(void *priv);
	/*
	 * Choose the mirror for @req: return one of req->candidates. Called
	 * for every read, concurrently, in the submitting task's context:
	 * must not sleep, and should be fast. Kernel code cannot use floating
	 * point here.
	 */
	int		(*select)(void *priv, const struct raid1_read_request *req);

	struct list_head list;
};

/*
 * The mirror for @req on @array: one of req->candidates, or -1 to leave
 * the choice to md's read_balance(). Called like
 * raid1_read_policy::select(): replacements must not sleep.
 */
ZAPOS_REPLACEABLE_DECLARE(raid1_read_select, int,
			  const struct raid1_policy_array *, array,
			  const struct raid1_read_request *, req);

#if IS_ENABLED(CONFIG_MD_RAID1)
int raid1_register_read_policy(struct raid1_read_policy *policy);
void raid1_unregister_read_policy(struct raid1_read_policy *policy);
#endif

#endif /* _LINUX_RAID1_READ_POLICY_H */
