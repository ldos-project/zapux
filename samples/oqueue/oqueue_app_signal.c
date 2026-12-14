// SPDX-License-Identifier: GPL-2.0
/*
 * Application intent as an OQueue.
 *
 * A thread opens /dev/oqueue_app_signal and writes struct oq_app_signal
 * records (oqueue_app_signal.h): its phase (latency-sensitive, background,
 * idle), its latency objective, the latency it last saw and a lease. Each
 * accepted record is produced into the app_signal defined OQueue, so that
 * observers (tools/oqueue/bpf/app_trace.bpf.c) can join what applications
 * say with what the kernel does. The module only publishes: it takes no
 * action, holds no task references and runs no workers.
 */
#include <linux/fs.h>
#include <linux/ktime.h>
#include <linux/list.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/oqueue.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/uaccess.h>

#include "oqueue_app_signal.h"

OQUEUE_DECLARE(app_signal, unsigned int, tid, u64, cookie, unsigned int, phase,
	       u64, slo_ns, u64, latency_ns, u64, expires_ns);
OQUEUE_DEFINE(app_signal, unsigned int, tid, u64, cookie, unsigned int, phase,
	      u64, slo_ns, u64, latency_ns, u64, expires_ns);

struct app_signal_owner {
	struct list_head link;
	unsigned int tid;
	u64 cookie;
	u64 last_seq;
};

/* One stream per key: a close must never clear another open's live lease. */
#define APP_SIGNAL_MAX_OWNERS 1024U
static LIST_HEAD(app_signal_owners);
static DEFINE_MUTEX(app_signal_owners_lock);
static unsigned int app_signal_nr_owners;

static int app_signal_open(struct inode *inode, struct file *file)
{
	unsigned int tid = task_pid_nr(current);
	u64 cookie = current->start_boottime;
	struct app_signal_owner *owner, *existing;
	int ret = 0;

	mutex_lock(&app_signal_owners_lock);
	list_for_each_entry(existing, &app_signal_owners, link) {
		if (existing->tid == tid && existing->cookie == cookie) {
			ret = -EBUSY;
			goto out;
		}
	}
	if (app_signal_nr_owners >= APP_SIGNAL_MAX_OWNERS) {
		ret = -ENOSPC;
		goto out;
	}
	owner = kzalloc(sizeof(*owner), GFP_KERNEL);
	if (!owner) {
		ret = -ENOMEM;
		goto out;
	}
	owner->tid = tid;
	owner->cookie = cookie;
	list_add(&owner->link, &app_signal_owners);
	app_signal_nr_owners++;
	file->private_data = owner;
out:
	mutex_unlock(&app_signal_owners_lock);
	return ret;
}

static ssize_t app_signal_write(struct file *file, const char __user *buf,
			       size_t len, loff_t *ppos)
{
	struct app_signal_owner *owner = file->private_data;
	struct oq_app_signal msg;

	if (owner->tid != task_pid_nr(current) ||
	    owner->cookie != current->start_boottime)
		return -EPERM;
	if (len != sizeof(msg))
		return -EINVAL;
	if (copy_from_user(&msg, buf, sizeof(msg)))
		return -EFAULT;
	if (!msg.seq || msg.seq <= owner->last_seq ||
	    msg.version != OQ_APP_SIGNAL_VERSION ||
	    msg.phase > OQ_APP_SIGNAL_BACKGROUND ||
	    msg.slo_ns > 1000000000ULL ||
	    msg.latency_ns > 60000000000ULL ||
	    msg.lease_ns > 1000000000ULL)
		return -EINVAL;
	if (msg.phase == OQ_APP_SIGNAL_IDLE) {
		if (msg.slo_ns || msg.lease_ns)
			return -EINVAL;
	} else if (!msg.slo_ns || !msg.lease_ns) {
		return -EINVAL;
	}
	/*
	 * Serialize publication with release, including synchronous callbacks:
	 * an old cookie's IDLE lookup/delete must finish before a recycled TID
	 * can publish its replacement. The VFS write reference pins owner.
	 */
	mutex_lock(&app_signal_owners_lock);
	owner->last_seq = msg.seq;
	OQUEUE_PRODUCE(app_signal, owner->tid, owner->cookie, msg.phase,
		       msg.slo_ns, msg.latency_ns,
		       msg.lease_ns ? ktime_get_ns() + msg.lease_ns : 0);
	mutex_unlock(&app_signal_owners_lock);
	return sizeof(msg);
}

static int app_signal_release(struct inode *inode, struct file *file)
{
	struct app_signal_owner *owner = file->private_data;

	/* Serialize IDLE before permitting a new open for the same identity. */
	mutex_lock(&app_signal_owners_lock);
	OQUEUE_PRODUCE(app_signal, owner->tid, owner->cookie,
		       OQ_APP_SIGNAL_IDLE, 0, 0, 0);
	list_del(&owner->link);
	app_signal_nr_owners--;
	mutex_unlock(&app_signal_owners_lock);
	file->private_data = NULL;
	kfree(owner);
	return 0;
}

static const struct file_operations app_signal_fops = {
	.owner = THIS_MODULE,
	.open = app_signal_open,
	.write = app_signal_write,
	.release = app_signal_release,
	.llseek = NULL,
};

static struct miscdevice app_signal_device = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "oqueue_app_signal",
	.fops = &app_signal_fops,
	.mode = 0600,
};

static int __init app_signal_init(void)
{
	static_assert(sizeof(struct oq_app_signal) == 40);
	return misc_register(&app_signal_device);
}

static void __exit app_signal_exit(void)
{
	misc_deregister(&app_signal_device);
}

module_init(app_signal_init);
module_exit(app_signal_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("OQueue application intent ingress (no policy or actuation)");
