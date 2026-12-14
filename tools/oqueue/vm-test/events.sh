#!/bin/busybox sh
# SPDX-License-Identifier: GPL-2.0
# Defined OQueues (<linux/oqueue_events.h>) and inline observers. Run via
# run.sh.
/bin/busybox --install -s /bin
mount -t proc none /proc; mount -t sysfs none /sys; mount -t devtmpfs none /dev
OQ=/sys/kernel/oqueue; mount -t oqueue none $OQ
step() { echo; echo "=== $* ==="; }
E() { echo $OQ/fn/oqueue_tp_$1/entry; }

step "defined OQueues"; ls $OQ/fn | grep oqueue_tp_; grep oqueue_tp_ $OQ/strong_functions
step "sched_switch metadata"; sed -n '/strong_observable/p;/prototype/,/^static_branch_enabled/p' $(E sched_switch)/metadata.yaml
step "sched_switch"; oqcat -n 3 $(E sched_switch)/strong_observe
step "sched_wakeup"; oqcat -n 3 $(E sched_wakeup)/strong_observe
step "sched_wakeup_new"; oqcat -n 1 $(E sched_wakeup_new)/strong_observe & sleep 0.3; /bin/busybox true; wait

step "futex PI"
for e in futex_pi_block futex_pi_wait_end futex_pi_handoff; do
	oqcat -n 3 $(E $e)/strong_observe > /tmp/$e & done
sleep 0.5; pi_contend 3 20; wait
for e in futex_pi_block futex_pi_wait_end futex_pi_handoff; do echo "-- $e"; cat /tmp/$e; done

step "block_rq_complete"
oqcat -n 3 $(E block_rq_complete)/strong_observe & sleep 0.3
dd if=/dev/vda of=/dev/null bs=4k count=4 iflag=direct 2>/dev/null; wait

step "inline observer (sample module)"
insmod /oqueue_sample.ko; dmesg | grep "oqueue_sample:"
grep attached $(E sched_wakeup)/metadata.yaml
oqcat -r 1 $OQ/samples/oqueue/ticks/weak_observe; sleep 1
oqcat -r 1 $OQ/samples/oqueue/ticks/weak_observe
rmmod oqueue_sample; grep -e attached -e static_branch_enabled $(E sched_wakeup)/metadata.yaml

step "replaceable (prefetch module)"
C=$OQ/fn/oqueue_replaceable_ra_window
sed -n '/prototype/,$p' $C/exit/metadata.yaml
insmod /oqueue_prefetch.ko; dmesg | grep "replaces ra_window"
grep -e replacement $C/entry/metadata.yaml
oqcat -n 2 $C/entry/strong_observe > /tmp/ra_entry &
oqcat -n 2 $C/exit/strong_observe > /tmp/ra_exit & sleep 0.3
echo 3 > /proc/sys/vm/drop_caches
dd if=/dev/vda of=/dev/null bs=4k count=256 2>/dev/null; wait
cat /tmp/ra_entry /tmp/ra_exit
grep . /sys/module/oqueue_prefetch/parameters/*
rmmod oqueue_prefetch; dmesg | grep "no longer replaces ra_window"
grep -e attached -e replacement -e static_branch_enabled $C/entry/metadata.yaml
dd if=/dev/vda of=/dev/null bs=4k count=256 skip=1024 2>/dev/null && echo "readahead after rmmod: ok"

step "dmesg"; dmesg | grep -i -E "bug|warn|kasan|lockdep|Call Trace" | head -20
echo OQUEUE_EVENTS_DONE
poweroff -f
