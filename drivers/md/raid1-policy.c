// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Pluggable RAID-1 read selection and per-member completion OQueues; see
 * <linux/raid1_read_policy.h>. Included by raid1.c.
 */

#include <linux/oqueue.h>
#include <linux/raid1_read_policy.h>

static DEFINE_MUTEX(raid1_policies_lock);
static LIST_HEAD(raid1_policies);

/* "linux" means md's own read_balance(). */
static char raid1_read_policy_name[32] = "linux";

static int raid1_read_policy_set(const char *val, const struct kernel_param *kp)
{
	char name[sizeof(raid1_read_policy_name)];

	if (strscpy(name, val, sizeof(name)) < 0)
		return -ENAMETOOLONG;
	strim(name);
	if (!*name)
		return -EINVAL;
	mutex_lock(&raid1_policies_lock);
	strscpy(raid1_read_policy_name, name, sizeof(raid1_read_policy_name));
	mutex_unlock(&raid1_policies_lock);
	return 0;
}

static int raid1_read_policy_get(char *buf, const struct kernel_param *kp)
{
	return sysfs_emit(buf, "%s\n", raid1_read_policy_name);
}

static const struct kernel_param_ops raid1_read_policy_ops = {
	.set	= raid1_read_policy_set,
	.get	= raid1_read_policy_get,
};
module_param_cb(read_policy, &raid1_read_policy_ops, NULL, 0644);
MODULE_PARM_DESC(read_policy,
		 "Read policy for arrays started from now on: linux, roundrobin, or a registered one");

int raid1_register_read_policy(struct raid1_read_policy *policy)
{
	struct raid1_read_policy *p;
	int ret = 0;

	if (!policy->name || !policy->select)
		return -EINVAL;
	mutex_lock(&raid1_policies_lock);
	list_for_each_entry(p, &raid1_policies, list) {
		if (!strcmp(p->name, policy->name)) {
			ret = -EEXIST;
			goto out;
		}
	}
	if (!strcmp(policy->name, "linux")) {
		ret = -EEXIST;
		goto out;
	}
	list_add_tail(&policy->list, &raid1_policies);
out:
	mutex_unlock(&raid1_policies_lock);
	return ret;
}
EXPORT_SYMBOL_GPL(raid1_register_read_policy);

/* Arrays using @policy hold a reference on its module, so none are left. */
void raid1_unregister_read_policy(struct raid1_read_policy *policy)
{
	mutex_lock(&raid1_policies_lock);
	list_del(&policy->list);
	mutex_unlock(&raid1_policies_lock);
}
EXPORT_SYMBOL_GPL(raid1_unregister_read_policy);

/* ---- roundrobin ---- */

static void *raid1_rr_attach(const struct raid1_policy_array *array)
{
	atomic_t *cursor = kzalloc(sizeof(*cursor), GFP_KERNEL);

	return cursor ?: ERR_PTR(-ENOMEM);
}

static void raid1_rr_detach(void *priv)
{
	kfree(priv);
}

static int raid1_rr_select(void *priv, const struct raid1_read_request *req)
{
	unsigned int i = atomic_inc_return((atomic_t *)priv);

	return req->candidates[i % req->nr_candidates];
}

static struct raid1_read_policy raid1_rr_policy = {
	.name	= "roundrobin",
	.owner	= THIS_MODULE,
	.attach	= raid1_rr_attach,
	.detach	= raid1_rr_detach,
	.select	= raid1_rr_select,
};

/* ---- The read choice ---- */

ZAPOS_REPLACEABLE_DEFINE(raid1_read_select, int,
			 const struct raid1_policy_array *, array,
			 const struct raid1_read_request *, req)
{
	const struct r1conf *conf =
		container_of_const(array, struct r1conf, policy_array);

	if (!conf->read_policy)
		return -1;
	return conf->read_policy->select(conf->read_policy_priv, req);
}

/* ---- Completion OQueues ---- */

static void raid1_completion_encode(const struct oqueue_type *type,
				    struct oqueue_cbor *c, const void *elem)
{
	const struct raid1_completion *e = elem;

	oqueue_cbor_map(c, 8);
	oqueue_cbor_text(c, "ts_ns");
	oqueue_cbor_uint(c, e->ts_ns);
	oqueue_cbor_text(c, "latency_ns");
	oqueue_cbor_uint(c, e->latency_ns);
	oqueue_cbor_text(c, "raid_latency_ns");
	oqueue_cbor_uint(c, e->raid_latency_ns);
	oqueue_cbor_text(c, "outstanding_pages");
	oqueue_cbor_uint(c, e->outstanding_pages);
	oqueue_cbor_text(c, "queue_len");
	oqueue_cbor_uint(c, e->queue_len);
	oqueue_cbor_text(c, "request_size_pages");
	oqueue_cbor_uint(c, e->request_size_pages);
	oqueue_cbor_text(c, "device_id");
	oqueue_cbor_uint(c, e->device_id);
	oqueue_cbor_text(c, "is_read");
	oqueue_cbor_bool(c, e->is_read);
}

static const struct oqueue_type raid1_completion_type = {
	.name	= "raid1_completion",
	.size	= sizeof(struct raid1_completion),
	.encode	= raid1_completion_encode,
};

static unsigned int raid1_pages(unsigned int sectors)
{
	return DIV_ROUND_UP(sectors, PAGE_SIZE >> SECTOR_SHIFT);
}

/* @r1_bio is being issued to @disk. */
static void raid1_policy_issue(struct r1conf *conf, struct r1bio *r1_bio,
			       int disk)
{
	atomic_add(raid1_pages(r1_bio->sectors),
		   &conf->mirrors[disk].inflight_pages);
}

/* @r1_bio's I/O on @disk completed. Called from bio completion. */
static void raid1_policy_complete(struct r1conf *conf, struct r1bio *r1_bio,
				  int disk, bool is_read)
{
	struct raid1_info *info = &conf->mirrors[disk];
	unsigned int pages = raid1_pages(r1_bio->sectors);
	struct raid1_completion c;

	c.outstanding_pages = atomic_sub_return(pages, &info->inflight_pages) +
			      pages;
	if (disk >= conf->nr_completions || !conf->completions[disk] ||
	    !r1_bio->issue_ns)
		return;

	c.ts_ns = ktime_get_ns();
	c.latency_ns = c.ts_ns - r1_bio->issue_ns;
	c.raid_latency_ns = c.ts_ns - r1_bio->start_ns;
	c.queue_len = info->rdev ? atomic_read(&info->rdev->nr_pending) : 0;
	c.request_size_pages = pages;
	c.device_id = disk;
	c.is_read = is_read;
	oqueue_produce(conf->completions[disk], &c);
}

/* ---- Array lifetime ---- */

static struct raid1_read_policy *raid1_find_policy(const char *name)
{
	struct raid1_read_policy *p;

	if (!strcmp(name, raid1_rr_policy.name))
		return &raid1_rr_policy;
	list_for_each_entry(p, &raid1_policies, list)
		if (!strcmp(p->name, name))
			return p;
	return NULL;
}

static void raid1_policy_stop(struct r1conf *conf)
{
	int i;

	if (conf->read_policy) {
		if (conf->read_policy->detach)
			conf->read_policy->detach(conf->read_policy_priv);
		if (conf->read_policy != &raid1_rr_policy)
			module_put(conf->read_policy->owner);
		conf->read_policy = NULL;
	}
	for (i = 0; i < conf->nr_completions; i++)
		oqueue_destroy(conf->completions[i]);
	kfree(conf->completions);
	conf->completions = NULL;
	conf->nr_completions = 0;
	kfree(conf->policy_array.name);
	conf->policy_array.name = NULL;
}

/* Create the completion OQueues and attach the selected read policy. */
static int raid1_policy_start(struct r1conf *conf)
{
	struct mddev *mddev = conf->mddev;
	struct raid1_read_policy *policy = NULL;
	void *priv = NULL;
	int i, ret;

	if (conf->completions)
		return 0;

	conf->completions = kcalloc(conf->raid_disks, sizeof(*conf->completions),
				    GFP_KERNEL);
	conf->policy_array.name = kstrdup(mdname(mddev), GFP_KERNEL);
	if (!conf->completions || !conf->policy_array.name) {
		ret = -ENOMEM;
		goto err;
	}
	conf->nr_completions = conf->raid_disks;
	for (i = 0; i < conf->raid_disks; i++) {
		char path[64];
		struct oqueue *q;

		snprintf(path, sizeof(path), "md.%s.member%d.completion",
			 mdname(mddev), i);
		q = oqueue_create(path, &raid1_completion_type, 0);
		if (IS_ERR(q)) {
			ret = PTR_ERR(q);
			goto err;
		}
		conf->completions[i] = q;
	}
	conf->policy_array.nr_disks = conf->raid_disks;
	conf->policy_array.completions = conf->completions;

	mutex_lock(&raid1_policies_lock);
	if (strcmp(raid1_read_policy_name, "linux")) {
		policy = raid1_find_policy(raid1_read_policy_name);
		if (!policy || (policy != &raid1_rr_policy &&
				!try_module_get(policy->owner))) {
			pr_err("md/raid1:%s: unknown read policy '%s'\n",
			       mdname(mddev), raid1_read_policy_name);
			mutex_unlock(&raid1_policies_lock);
			ret = -EINVAL;
			goto err;
		}
	}
	mutex_unlock(&raid1_policies_lock);

	if (policy && policy->attach) {
		priv = policy->attach(&conf->policy_array);
		if (IS_ERR(priv)) {
			if (policy != &raid1_rr_policy)
				module_put(policy->owner);
			ret = PTR_ERR(priv);
			goto err;
		}
	}
	conf->read_policy_priv = priv;
	conf->read_policy = policy;
	pr_info("md/raid1:%s: read policy %s\n", mdname(mddev),
		policy ? policy->name : "linux");
	return 0;
err:
	raid1_policy_stop(conf);
	return ret;
}

/*
 * Ask the array's read policy, or the replacement of raid1_read_select, for a
 * mirror. Returns -1 if neither chooses, or there is no candidate, so
 * md's own read_balance() decides.
 */
static int raid1_policy_read_balance(struct r1conf *conf,
				     struct r1bio *r1_bio)
{
	struct raid1_read_policy *policy = conf->read_policy;
	struct raid1_read_request req;
	unsigned int i;
	int disk;

	if (!policy && !oqueue_replaced(raid1_read_select))
		return -1;

	req.sector = r1_bio->sector;
	req.sectors = r1_bio->sectors;
	req.nr_candidates = 0;
	for (disk = 0; disk < conf->raid_disks * 2 &&
		       req.nr_candidates < RAID1_POLICY_MAX_CANDIDATES; disk++) {
		if (r1_bio->bios[disk] == IO_BLOCKED ||
		    !rdev_readable(conf->mirrors[disk].rdev, r1_bio))
			continue;
		req.candidates[req.nr_candidates++] = disk;
	}
	if (!req.nr_candidates)
		return -1;

	disk = ZAPOS_REPLACE(raid1_read_select, &conf->policy_array, &req);
	if (disk < 0)
		return -1;
	/* As in choose_best_rdev(): with another choice, fail fast. */
	if (req.nr_candidates > 1)
		set_bit(R1BIO_FailFast, &r1_bio->state);
	for (i = 0; i < req.nr_candidates; i++)
		if (req.candidates[i] == disk)
			return disk;
	pr_warn_ratelimited("md/raid1:%s: read policy %s chose %d, not a candidate\n",
			    mdname(conf->mddev), policy ? policy->name : "replacement",
			    disk);
	return req.candidates[0];
}
