/* SPDX-License-Identifier: GPL-2.0 */
/*
 * For mechanism policies that keep each lruvec's folios on lists of their
 * own, and take them from the kernel's lists in their import() and give
 * them back in their export() (see oqueue_policy_set_state() in
 * <linux/oqueue_replace.h>).
 */
#ifndef _LINUX_OQUEUE_LRU_H
#define _LINUX_OQUEUE_LRU_H

#include <linux/errno.h>

struct lruvec;

#ifdef CONFIG_OQUEUE
/*
 * Call @fn on each online node's lruvec of every memcg (the node's own
 * lruvec without memcg), from process context, until it returns non-zero,
 * which is returned. @fn may sleep.
 */
int oqueue_lru_for_each_lruvec(int (*fn)(struct lruvec *lruvec, void *data),
			       void *data);
#else
static inline int
oqueue_lru_for_each_lruvec(int (*fn)(struct lruvec *lruvec, void *data),
			   void *data)
{
	return -EOPNOTSUPP;
}
#endif

#endif /* _LINUX_OQUEUE_LRU_H */
