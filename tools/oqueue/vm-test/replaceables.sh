#!/bin/busybox sh
# SPDX-License-Identifier: GPL-2.0
# Replaceable functions: the listing, observing them, the replaced path of
# every one of them under writeback, reclaim, compaction and readahead, and
# unloading a replacement that sleeps.
# Run via run.sh.
/bin/busybox --install -s /bin
mount -t proc none /proc; mount -t sysfs none /sys; mount -t devtmpfs none /dev
OQ=/sys/kernel/oqueue; mount -t oqueue none $OQ
step() { echo; echo "=== $* ==="; }
C() { echo $OQ/fn/oqueue_replaceable_$1; }

# Write the 1 GiB scratch disk through the page cache, beyond the dirty
# limits, to throttle the writer and wake the flusher; read it with most of
# memory full, to force reclaim; and compact.
load() {
	dd if=/dev/zero of=/dev/vda bs=1M count=768 2>/dev/null; sync
	echo 3 > /proc/sys/vm/drop_caches
	dd if=/dev/vda of=/dev/null bs=4k 2>/dev/null
	mkdir -p /mnt; mount -t tmpfs -o size=1700M none /mnt
	dd if=/dev/zero of=/mnt/fill bs=1M count=1500 2>/dev/null
	dd if=/dev/vda of=/dev/null bs=64k 2>/dev/null
	echo 1 > /proc/sys/vm/compact_memory
	rm /mnt/fill; umount /mnt
}

step "replaceables"; cat $OQ/replaceables
step "metadata"; sed -n '/prototype/,$p' $(C get_next_ra_size)/exit/metadata.yaml
step "btf"
for c in $(cut -d' ' -f1 $OQ/replaceables); do
	grep -q 'prototype: null' $(C $c)/entry/metadata.yaml && echo "no prototype: $c"
done; echo "checked $(wc -l < $OQ/replaceables) replaceables"

step "observed, not replaced"
oqcat -n 1 $(C get_init_ra_size)/entry/strong_observe > /tmp/e &
oqcat -n 1 $(C get_init_ra_size)/exit/strong_observe > /tmp/x & sleep 0.3
echo 3 > /proc/sys/vm/drop_caches; dd if=/dev/vda of=/dev/null bs=4k count=8 2>/dev/null
wait; cat /tmp/e /tmp/x

step "raid1 read choice"
# A RAID-1 of two loop devices on tmpfs, assembled without a superblock,
# with the roundrobin policy: raid1_read_select alternates mirrors.
mkdir -p /r; mount -t tmpfs none /r
for i in 0 1; do
	dd if=/dev/zero of=/r/m$i bs=1M count=16 2>/dev/null
	losetup /dev/loop$i /r/m$i
done
echo roundrobin > /sys/module/raid1/parameters/read_policy
echo md0 > /sys/module/md_mod/parameters/new_array; M=/sys/block/md0/md
echo none > $M/metadata_version; echo raid1 > $M/level; echo 2 > $M/raid_disks
for i in 0 1; do echo "$(cat /sys/block/loop$i/dev)" > $M/new_dev; done
for i in 0 1; do echo $i > $M/dev-loop$i/slot; echo 16384 > $M/dev-loop$i/size; done
echo 16384 > $M/component_size; echo none > $M/resync_start
echo active > $M/array_state
timeout 20 oqcat -n 4 $(C raid1_read_select)/exit/strong_observe > /tmp/rr &
sleep 0.3; dd if=/dev/md0 of=/dev/null bs=4k count=4 iflag=direct 2>/dev/null
wait; echo "mirrors chosen: $(sed 's/.*"ret":\([-0-9]*\).*/\1/' /tmp/rr | tr '\n' ' ')"
echo clear > $M/array_state
echo linux > /sys/module/raid1/parameters/read_policy
for i in 0 1; do losetup -d /dev/loop$i; done; umount /r

step "passthrough replacements on all"
insmod /oqueue_passthrough.ko
echo "unreplaced: $(grep -c ' -$' $OQ/replaceables)"
grep get_next_ra_size $OQ/replaceables
grep replacement $(C get_next_ra_size)/entry/metadata.yaml
timeout 60 oqcat -n 1 $(C inactive_is_low)/exit/strong_observe > /tmp/il &
timeout 60 oqcat -n 1 $(C wb_max_pause)/exit/strong_observe > /tmp/wb &
# Void replaceables, and the decisions they produce.
timeout 60 oqcat -n 1 $(C get_scan_count)/exit/strong_observe > /tmp/gs &
for q in lru_scan_count dirty_limits wb_pos_ratio; do
	timeout 60 oqcat -n 1 $OQ/fn/oqueue_tp_$q/entry/strong_observe > /tmp/$q &
done
# A replaceable inlined from a header, and one named apart from its function.
timeout 60 oqcat -n 1 $(C slab_want_init_on_alloc)/exit/strong_observe > /tmp/sl &
timeout 60 oqcat -n 1 $(C compaction_too_many_isolated)/exit/strong_observe > /tmp/ti &
load; wait; cat /tmp/il /tmp/wb /tmp/gs /tmp/lru_scan_count /tmp/dirty_limits \
	/tmp/wb_pos_ratio /tmp/sl /tmp/ti
grep -E '^ret: ' $(C get_scan_count)/exit/metadata.yaml
grep -E '^(pgscan_kswapd|pgscan_direct|compact_migrate_scanned|compact_free_scanned|nr_dirty_threshold|nr_written) ' /proc/vmstat

step "scheduling, kyber, khugepaged and ext4"
echo kyber > /sys/block/vda/queue/scheduler
T=/sys/kernel/mm/transparent_hugepage
echo always > $T/enabled; echo 10 > $T/khugepaged/scan_sleep_millisecs
# Not pick_next_dl_entity (no deadline tasks here), schedutil's (no
# cpufreq driver in the VM) or khugepaged's collapse decisions (memory is
# already huge with THP always on).
CS="can_migrate_task pick_next_task_fair calculate_percentile
    hpage_collapse_scan_pmd ext4_find_group_orlov ext4_find_group_other
    ext4_inode_to_goal_block"
for c in $CS; do
	timeout 20 oqcat -n 1 $(C $c)/exit/strong_observe > /tmp/x_$c &
done
sleep 0.3
for i in 1 2 3 4 5 6; do timeout 3 sh -c 'while :; do :; done' & done
# A big anonymous buffer for khugepaged to scan.
timeout 5 dd if=/dev/zero of=/dev/null bs=16M 2>/dev/null &
mke2fs -q /dev/vda 262144 && mount -t ext4 /dev/vda /mnt &&
	mkdir /mnt/d && echo hi > /mnt/d/f &&
	dd if=/dev/zero of=/mnt/d/g bs=64k count=64 2>/dev/null && sync &&
	umount /mnt
dd if=/dev/vda of=/dev/null bs=4k count=50000 2>/dev/null
wait
for c in $CS; do echo "$c: $(cat /tmp/x_$c)"; done
echo mq-deadline > /sys/block/vda/queue/scheduler

step "void decisions and their OQueues"
# Not preempt_equal (it needs real-time or deadline tasks) or vmpressure's
# (CONFIG_MEMCG is off).
QS="wb_limits wb_write_bandwidth wb_dirty_ratelimit zone_wmarks
    ext4_mb_best_extent"
for q in $QS; do
	timeout 90 oqcat -n 1 $OQ/fn/oqueue_tp_$q/entry/strong_observe > /tmp/q_$q &
done
for c in __setup_per_zone_wmarks ext4_mb_measure_extent; do
	timeout 90 oqcat -n 1 $(C $c)/exit/strong_observe > /tmp/x_$c &
done
sleep 0.3
echo $(($(cat /proc/sys/vm/min_free_kbytes) + 1024)) > /proc/sys/vm/min_free_kbytes
mke2fs -q /dev/vda 262144 && mount -t ext4 /dev/vda /mnt &&
	dd if=/dev/zero of=/mnt/g bs=64k count=64 2>/dev/null && sync &&
	umount /mnt
# Throttle a writer for long enough to update its dirty rate limit.
echo 4194304 > /proc/sys/vm/dirty_bytes
dd if=/dev/zero of=/dev/vda bs=1M count=256 2>/dev/null; sync
echo 20 > /proc/sys/vm/dirty_ratio
load
wait
for q in $QS; do echo "$q: $(cat /tmp/q_$q)"; done
for c in __setup_per_zone_wmarks ext4_mb_measure_extent; do
	echo "$c: $(cat /tmp/x_$c)"
done

step "vma, vmalloc, overcommit, tmpfs and fragmentation"
# Not can_vma_merge_before (no mapping is placed just below a mergeable
# one here) or fragmentation_index (no failing high-order allocation).
CS="can_vma_merge_after anon_vma_compatible lazy_max_pages
    __vm_enough_memory vm_commit_limit shmem_default_max_blocks
    shmem_default_max_inodes fragmentation_score_node extfrag_for_order"
for c in $CS; do
	timeout 20 oqcat -n 1 $(C $c)/exit/strong_observe > /tmp/x_$c &
done
sleep 0.3
mkdir -p /t; mount -t tmpfs none /t; umount /t
grep CommitLimit /proc/meminfo
# Forks allocate vmalloc'ed stacks, freed lazily; mappings merge.
for i in $(seq 200); do /bin/busybox true; done
dd if=/dev/zero of=/dev/null bs=16M count=8 2>/dev/null
echo 1 > /proc/sys/vm/compact_memory
cat /sys/kernel/debug/extfrag/extfrag_index > /dev/null 2>&1
wait
for c in $CS; do echo "$c: $(cut -c1-120 /tmp/x_$c)"; done

step "detached"
rmmod oqueue_passthrough
echo "replaced: $(grep -vc ' -$' $OQ/replaceables)"
load; echo "load without replacements: ok"

step "sleeping replacement"
# Four readers, each sleeping 20 ms in every readahead decision; unload
# the replacement while they are in it.
insmod /oqueue_passthrough.ko ra_sleep_us=20000
for r in 1 2 3 4; do
	(for i in 1 2 3 4 5; do
		dd if=/dev/vda of=/dev/null bs=4k skip=$((r * 40000 + i * 4000)) \
			count=2048 2>/dev/null
	done) &
done
sleep 0.5; echo "calls before unloading: $(cat /sys/module/oqueue_passthrough/parameters/ra_calls)"
rmmod oqueue_passthrough; wait
dmesg | grep "calls in ra_window replacement"

step "perturbing a decision"
# Four times Linux's initial readahead window: the default gives 4 pages
# for a 1-page read with a 2048-page maximum, so the window is 16.
insmod /oqueue_perturb.ko name=get_init_ra_size mode=scale pct=400
timeout 20 oqcat -n 1 $(C get_init_ra_size)/exit/strong_observe > /tmp/pe &
sleep 0.3; echo 3 > /proc/sys/vm/drop_caches
dd if=/dev/vda of=/dev/null bs=4k count=8 2>/dev/null
wait; cat /tmp/pe
grep replacement $(C get_init_ra_size)/entry/metadata.yaml
rmmod oqueue_perturb; dmesg | grep "oqueue_perturb:"

step "dmesg"; dmesg | grep -i -E "bug|warn|kasan|lockdep|Call Trace" | head -20
echo ZAPOS_REPLACEABLES_DONE
poweroff -f
