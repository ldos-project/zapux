// SPDX-License-Identifier: GPL-2.0
/*
 * Walking every lruvec, for mechanism policies' import() and export(); see
 * <linux/oqueue_lru.h>.
 */

#include <linux/memcontrol.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/oqueue_lru.h>

int oqueue_lru_for_each_lruvec(int (*fn)(struct lruvec *lruvec, void *data),
			       void *data)
{
	int nid, ret;

	for_each_online_node(nid) {
		struct mem_cgroup *memcg = mem_cgroup_iter(NULL, NULL, NULL);

		do {
			ret = fn(mem_cgroup_lruvec(memcg, NODE_DATA(nid)), data);
			if (ret) {
				mem_cgroup_iter_break(NULL, memcg);
				return ret;
			}
			cond_resched();
		} while ((memcg = mem_cgroup_iter(NULL, memcg, NULL)));
	}
	return 0;
}
EXPORT_SYMBOL_GPL(oqueue_lru_for_each_lruvec);
