#!/bin/busybox sh
# SPDX-License-Identifier: GPL-2.0
# Replacing the LRU's data structure at runtime: activate
# oqueue_lru_identity, a policy whose import() moves the evictable folios
# to lists of its own and whose export() moves them back, idle and under
# reclaim, checking after each step that the lists changed hands and that
# reclaim goes on; then load oqueue_lru_s3fifo and take reclaim's decisions
# over and back under load, and do the same with its BPF port
# (tools/oqueue/bpf/s3fifo.bpf.c), cold, and warming up first, which the
# kernel commits once the policy proposes; then MRU and LFU in BPF (mru.bpf.c, lfu.bpf.c), which order the inactive
# file list in their own maps and propose reclaim's candidates, and a
# policy proposing junk. The BPF policies observe folio_mark_accessed()
# (the reachability rule refuses a BPF replacement of it): its default must
# stay unreplaced, and their observer of its entry attached while they run.
# Run via run.sh, after make -C tools/oqueue/bpf.
/bin/busybox --install -s /bin
mount -t proc none /proc; mount -t sysfs none /sys; mount -t devtmpfs none /dev
OQ=/sys/kernel/oqueue; mount -t oqueue none $OQ
step() { echo; echo "=== $* ==="; }
P=/sys/module/oqueue_lru_identity/parameters
# Whether the lists are where the phase says (own: the module's; release:
# the kernel's), counting a mismatch, and the LRU's counters.
FAILS=0
check() {
	ph=$(cat $P/phase)
	echo "phase=$ph $(grep -E '^(Active|Inactive)\((file|anon)\)' /proc/meminfo | tr -s ' ' | tr '\n' ' ')"
	[ -z "$1" ] || [ "$ph" = "$1" ] || { echo "FAIL: phase $ph, not $1"; FAILS=$((FAILS + 1)); }
}
counts() {
	echo "adds $(cat $P/nr_add) scans $(cat $P/nr_scan) cutovers $(cat $P/nr_cutovers)"
}
# With memcg, part of the work runs in a child memcg, so folios are on the
# lruvecs of two memcgs.
MEMCG=0
inmemcg() {
	if [ $MEMCG = 1 ]; then
		sh -c "echo \$\$ > /sys/fs/cgroup/t/cgroup.procs; exec $*"
	else
		sh -c "$*"
	fi
}
# Memory pressure: a tmpfs file most of memory's size, and reads of a disk
# file larger than memory.
pressure() {
	dd if=/dev/zero of=/fill/z bs=1M count=1200 2>/dev/null
	dd if=/mnt/f of=/dev/null bs=1M 2>/dev/null
	rm -f /fill/z
	inmemcg dd if=/mnt/f of=/dev/null bs=1M 2>/dev/null
}

step "setup"
mkdir -p /mnt /fill /sys/fs/cgroup
mke2fs -q /dev/vda > /dev/null && mount -t ext4 /dev/vda /mnt
dd if=/dev/urandom of=/mnt/f bs=1M count=2560 2>/dev/null
# Read only by the BPF S3-FIFO steps, so not refaults (see there).
for o in s3fifo s3fifo_warmup; do
	dd if=/dev/urandom of=/mnt/r.$o bs=1M count=128 2>/dev/null
done; sync
mount -t tmpfs -o size=1500m none /fill
if mount -t cgroup2 none /sys/fs/cgroup 2>/dev/null &&
   grep -qw memory /sys/fs/cgroup/cgroup.controllers; then
	echo +memory > /sys/fs/cgroup/cgroup.subtree_control
	mkdir /sys/fs/cgroup/t && MEMCG=1
fi
echo "memcg: $MEMCG"
echo 3 > /proc/sys/vm/drop_caches
inmemcg dd if=/mnt/f of=/dev/null bs=1M count=64 2>/dev/null

step "the boundary"
grep -e lruvec_add_folio -e lruvec_del_folio -e lruvec_scan_list $OQ/replaceables

step "loaded, not active"
insmod /oqueue_lru_identity.ko || { echo "insmod failed"; poweroff -f; }
check release

step "own, idle"
echo own > $P/phase; check own; counts

step "reclaim while owned"
pressure; check own; counts
grep -e pgscan_kswapd -e pgsteal_kswapd -e pgscan_direct /proc/vmstat

step "release, idle"
echo release > $P/phase; check release

step "switch 20 times under reclaim"
( pressure; pressure ) &
W=$!
n=0
while [ $n -lt 20 ]; do
	echo own > $P/phase; sleep 0.3; check own
	echo release > $P/phase; sleep 0.3; check release
	n=$((n + 1))
done
wait $W
counts

step "unload while owned, then reload"
echo own > $P/phase; pressure
rmmod oqueue_lru_identity; echo "rmmod: $?"
insmod /oqueue_lru_identity.ko; check; rmmod oqueue_lru_identity

step "S3-FIFO: off, warmup, own, off, under reclaim"
S=/sys/module/oqueue_lru_s3fifo/parameters
s3() {
	echo "phase $(cat $S/phase): promoted $(cat $S/nr_promote) evicted $(cat $S/nr_evict) second chances $(cat $S/nr_second_chance) demoted $(cat $S/nr_demote) accesses $(cat $S/nr_accessed)"
}
insmod /oqueue_lru_s3fifo.ko || { echo "insmod s3fifo failed"; FAILS=$((FAILS + 1)); }
grep -c oqueue_lru_s3fifo $OQ/replaceables
for ph in off warmup own off; do
	echo $ph > $S/phase; pressure; s3
	grep -E "^(Active|Inactive)\((file|anon)\)" /proc/meminfo | tr -s ' ' | tr '\n' ' '; echo
done
echo own > $S/phase; ( pressure ) & W=$!
sleep 1; rmmod oqueue_lru_s3fifo; echo "rmmod while reclaiming: $?"
wait $W
insmod /oqueue_lru_identity.ko; check; rmmod oqueue_lru_identity

step "S3-FIFO in BPF: owning cold, and warming up first, under reclaim"
# The policy's counters, from oqbpf's output.
bvar() { sed -n "s/.*: $1=//p" /tmp/bpf | tail -1; }
# folio_mark_accessed() keeps its default; the policy observes its entry.
ACC=$OQ/fn/oqueue_replaceable_folio_mark_accessed/entry/metadata.yaml
observed() {
	grep -q '^folio_mark_accessed -$' $OQ/replaceables ||
		{ echo "FAIL: $1 replaces folio_mark_accessed"; FAILS=$((FAILS + 1)); }
	grep '^attached:' $ACC
	grep -q '^attached: [1-9]' $ACC ||
		{ echo "FAIL: $1 does not observe folio_mark_accessed"; FAILS=$((FAILS + 1)); }
}
bpfcheck() {
	for v in nr_promote nr_evict nr_second_chance nr_demote nr_accessed nr_stay_s nr_reset nr_heard nr_proposed; do
		printf "%s=%s " $v "$(bvar $v)"
	done
	echo
}
for o in s3fifo s3fifo_warmup; do
	oqbpf -t 600 /$o.bpf.o > /tmp/bpf 2>&1 & B=$!
	sleep 1
	grep -E "^(folio_mark_accessed|lru_add|lruvec_add_folio|lruvec_add_folio_tail|folio_inactive_verdict|folio_keep_active|inactive_is_low) " $OQ/replaceables
	pressure; pressure
	# Reread a file not read before: folio_mark_accessed()'s default
	# activates what is read again, and the policy keeps it in S.
	for i in 1 2 3; do dd if=/mnt/r.$o of=/dev/null bs=1M 2>/dev/null; done
	grep -E "^(Active|Inactive)\((file|anon)\)" /proc/meminfo | tr -s ' ' | tr '\n' ' '; echo
	grep '^s3fifo ' $OQ/policies > /tmp/pol; cat /tmp/pol
	observed $o
	kill $B; wait $B
	cat /tmp/bpf | grep -v "^libbpf"
	bpfcheck
	[ "$(bvar nr_accessed)" -gt 0 ] || { echo "FAIL: $o counted no accesses"; FAILS=$((FAILS + 1)); }
	[ "$(bvar nr_stay_s)" -gt 0 ] || { echo "FAIL: $o kept no folio Linux activated on access in S"; FAILS=$((FAILS + 1)); }
	case $o in
	s3fifo)
		[ "$(bvar nr_evict)" -gt 0 ] || { echo "FAIL: $o evicted nothing"; FAILS=$((FAILS + 1)); } ;;
	s3fifo_warmup)
		[ "$(bvar nr_evict)" -gt 0 ] || { echo "FAIL: $o evicted nothing"; FAILS=$((FAILS + 1)); }
		[ "$(bvar nr_heard)" -ge 1000 ] || { echo "FAIL: $o observed too few verdicts"; FAILS=$((FAILS + 1)); }
		[ "$(bvar nr_proposed)" -ge 1 ] || { echo "FAIL: $o did not propose"; FAILS=$((FAILS + 1)); }
		grep -q '^s3fifo active ' /tmp/pol || { echo "FAIL: $o not committed"; FAILS=$((FAILS + 1)); }
		dmesg | grep -q 'policy s3fifo committed' || { echo "FAIL: $o commit not logged"; FAILS=$((FAILS + 1)); } ;;
	esac
	# struct_ops maps detach once their last reference goes.
	for i in $(seq 50); do
		grep -q "^lruvec_add_folio -$" $OQ/replaceables && break
		sleep 0.1
	done
	grep -q "^lruvec_add_folio -$" $OQ/replaceables || { echo "FAIL: $o still attached"; FAILS=$((FAILS + 1)); }
	insmod /oqueue_lru_identity.ko; check; rmmod oqueue_lru_identity
done

step "candidates: MRU and LFU in BPF, their own order over the LRU, under reclaim"
# Wait for a policy's struct_ops maps to detach, then check the lists.
detached() {
	for i in $(seq 50); do
		grep -q "^lru_candidates -$" $OQ/replaceables && break
		sleep 0.1
	done
	grep -q "^lru_candidates -$" $OQ/replaceables || { echo "FAIL: $1 still attached"; FAILS=$((FAILS + 1)); }
	insmod /oqueue_lru_identity.ko; check; rmmod oqueue_lru_identity
}
# MRU (mru.bpf.c) and LFU (lfu.bpf.c), each an index in its own maps.
for o in mru lfu; do
	oqbpf -t 600 /$o.bpf.o > /tmp/bpf 2>&1 & B=$!
	sleep 1
	grep -E "^(lru_candidates|lruvec_add_folio|lruvec_del_folio|folio_mark_accessed|lru_add) " $OQ/replaceables
	pressure; pressure
	grep -E "^(Active|Inactive)\((file|anon)\)" /proc/meminfo | tr -s ' ' | tr '\n' ' '; echo
	observed $o
	kill $B; wait $B
	for v in nr_link nr_unlink nr_requests nr_proposed nr_taken nr_stale nr_refused nr_unseen nr_spent nr_promoted nr_swept_down nr_rotated nr_epochs nr_accessed nr_moved nr_deactivated; do
		[ -n "$(bvar $v)" ] && printf "%s=%s " $v "$(bvar $v)"
	done; echo
	[ "$(bvar nr_taken)" -gt 0 ] || { echo "FAIL: $o isolated nothing"; FAILS=$((FAILS + 1)); }
	[ "$(bvar nr_accessed)" -gt 0 ] || { echo "FAIL: $o observed no accesses"; FAILS=$((FAILS + 1)); }
	[ "$(bvar nr_requests)" -gt 0 ] || { echo "FAIL: $o was asked for nothing"; FAILS=$((FAILS + 1)); }
	detached $o
done

step "candidates: the kernel's check refuses junk pfns, under reclaim"
oqbpf -t 600 /lru_junk.bpf.o > /tmp/bpf 2>&1 & B=$!
sleep 1
pressure
kill $B; wait $B
for v in nr_requests nr_ok nr_ok_pages nr_enoent nr_esrch nr_erange nr_eperm nr_ebusy nr_enospc nr_eagain nr_other; do
	printf "%s=%s " $v "$(bvar $v)"
done; echo
[ "$(bvar nr_requests)" -gt 0 ] || { echo "FAIL: lru_junk was asked for nothing"; FAILS=$((FAILS + 1)); }
[ "$(bvar nr_enoent)" -gt 0 ] || { echo "FAIL: no junk pfn was refused"; FAILS=$((FAILS + 1)); }
[ "$(bvar nr_other)" = 0 ] || { echo "FAIL: unexpected answers"; FAILS=$((FAILS + 1)); }
detached lru_junk

step "reclaim with every module unloaded"
pressure; echo "reclaim after unloading: ok"
umount /fill /mnt

step "dmesg"; dmesg | grep -i -E "bug|warn|list_|corrupt|lru_identity|s3fifo|Call Trace|oqueue" | head -30
# No hand-back failed, and no list was found corrupt.
n=$(dmesg | grep -c -e 'export failed' -e 'import failed' -e 'list_add corruption' -e 'list_del corruption')
echo "failures at hand-back: $n"
[ "$n" = 0 ] || FAILS=$((FAILS + 1))
echo "FAILS=$FAILS"
echo OQUEUE_LRU_UPGRADE_DONE
poweroff -f
